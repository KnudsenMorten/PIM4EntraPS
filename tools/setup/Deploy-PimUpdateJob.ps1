<#
.SYNOPSIS
    §53 -- deploy the NIGHTLY UPDATER as an Azure Container Apps scheduled Job (`ca-pim-update`).
    ONE command. Idempotent. Cloud-only: no Windows host, no scheduled task, no VisualCron.

.DESCRIPTION
    PIM v2 is 100% cloud, and until this existed nothing in a customer environment updated it:
    every environment moved only when a human ran the deploy. That does not scale past a handful
    of customers, and it is why a live environment sat several versions behind while newer builds
    were released.

    This creates a Container Apps Job on a cron trigger, running the SAME pim-manager image with
    the entry `tools/pim-engine/update-job-entry.ps1`, which rolls the environment over ARM REST.
    It is the same shape the MSP downlink job already uses, and the same operator directive:
    "an Azure Container Apps scheduled JOB (cron), NOT a Windows scheduled task ... all run in
    cloud only compute" (2026-06-17).

    🔑 IT ROLLS, IT DOES NOT BUILD. The job needs no ACR push rights, no source tree and no git:
    it can only move the environment between images that already exist in the registry. Which
    image it may move to is `-TargetImage` -- an operator/ring decision, not the job's.

    🪤 A JOB CAN ROLL AN APP; A CONTAINER CANNOT ROLL ITSELF. That is exactly why the updater is a
    separate Job rather than a feature of the Manager. The job stamps its own image LAST, which
    takes effect on its NEXT run -- the run in progress finishes on the image it started with.

.PARAMETER TargetImage
    The image to roll to, e.g. myacr.azurecr.io/pim-manager:2.4.295. Leave empty to install the
    job "armed but idle": it runs nightly and reports that no target is approved, which is the
    correct steady state until you publish one.

.EXAMPLE
    .\Deploy-PimUpdateJob.ps1 -SubscriptionId <sub> -ResourceGroup rg-automateit-pim01 `
        -EnvName cae-pim -AcrName acrpimpim01 -ImageTag 2.4.295
    Installs the nightly updater at 03:00 UTC and points it at 2.4.295.
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string]$SubscriptionId,
    [Parameter(Mandatory)][string]$ResourceGroup,
    [Parameter(Mandatory)][string]$EnvName,
    [Parameter(Mandatory)][string]$AcrName,
    # 🔴 THE NIGHTLY BUILD NEEDS THE AGENT POOL, AND NOBODY IS WATCHING WHEN IT DOES NOT HAVE IT.
    # `az acr build` runs on ACR's build fleet regardless of where the command is issued, so on a
    # registry with public access off the shared agent is refused by the registry's own firewall
    # ("denied: client with IP ... is not allowed"). Being inside the VNet does not help the JOB,
    # because the JOB is not what connects. Every internal-only customer's 03:00 self-update would
    # fail this way, unattended, with the fleet silently staying behind.
    [string]$AcrAgentPoolName,
    [string]$ImageRepo   = 'pim-manager',
    [string]$ImageTag,                                  # the image the JOB ITSELF runs
    [string]$TargetImage,                               # what it rolls the environment TO
    [string]$JobName     = 'ca-pim-update',
    [string]$ManagerApp  = 'ca-pim-manager',
    [string]$TickJobName = 'ca-pim-tick',
    # 03:00 UTC daily. Stagger across an estate so 100 environments do not all roll at once.
    [string]$Cron        = '0 3 * * *',
    [string]$RegistryIdentityResourceId,                # user-assigned identity holding AcrPull
    # §55 -- WHAT LETS AN ENVIRONMENT WITH NO BUILD HOST UPDATE ITSELF.
    # Given a source URL, the job fetches the approved version's source and asks its OWN registry
    # to build it before rolling. Given none, it behaves exactly as before: roll to an image the
    # registry already holds. That default is deliberate -- it is what makes this safe to ship to
    # environments that already update themselves nightly.
    [string]$SourceUrlTemplate,                         # e.g. https://<store>/pim-src/pim-src-{version}.tar.gz?<read-sas>
    [string]$TargetVersion,                             # the approved version, e.g. 2.4.307 (preferred over -TargetImage)
    # §95.4 -- WHERE a Pro install's updates come from. 'Invardia' = Invardia's update platform (a signed manifest for the
    # ring Invardia has set for this environment; needs the install key -- PIM_UPLINK_KEY or the 'install-key' job -- and an
    # Invardia-issued Pro licence). 'InvardiaCommunity' = the signed Community channel. Omitted on a redeploy = the job keeps
    # what it has. UPDATE-SIGNED-ONLY-1 (owner 2026-11-24): the unsigned 'pim-src' choice was removed -- a job that still
    # carries PIM_UPDATE_SOURCE=pim-src / blob is REFUSED on a redeploy until -UpdateSource names a signed source.
    [ValidateSet('Invardia', 'InvardiaCommunity')][string]$UpdateSource,
    # 2026-09-13 -- THE UPDATE RING (operator: "nothing releases to ring 2 without my approve").
    # Every updater this installs ends with PIM_UPDATE_RING set. A NEW updater without -UpdateRing gets ring 3
    # (framework INSTALL-1 point 4, 2026-12-06); internal and test environments pass 0-2 explicitly. NOT passing it on a redeploy KEEPS the ring the
    # job already has -- a redeploy never promotes or demotes an environment (_PimUpdateRing.ps1).
    [ValidateRange(0,3)][int]$UpdateRing = 3,
    # The version this environment already runs, so its first nightly run ROLLS instead of rebuilding
    # it. Omitted => the job's existing PIM_UPDATE_LAST_BUILT is kept.
    [string]$LastBuiltVersion,
    # 2026-09-13 -- THE UPDATER'S DATABASE USER. The schema step runs as this job's managed identity, so
    # it needs a contained user exactly like the tick. Public SQL: granted from here with the SQL-admin
    # SPN (certificate). Private SQL (-SqlPrivate): added to the in-cloud bootstrap job and run inside.
    [string]$TenantId,
    [string]$SqlAdminClientId,
    [string]$SqlAdminCertThumbprint,
    [string]$SqlAdminClientSecret,
    # 71.33: grant the updater's database user as the SIGNED-IN az user (a member of the SQL admin group).
    [switch]$UseSignedInAccount,
    [switch]$SqlPrivate,
    [string]$DbInitJobName = 'ca-pim-dbinit',
    [switch]$SkipRoleAssignment,
    # 2026-09-15 -- THE SQL ADMIN GROUP. When this group is the SQL server's Entra admin, the updater's
    # identity is made a member of it on every run, so its schema step can log in without a contained user.
    # Never creates the group and never moves the admin -- that is Initialize-PimSqlAdminGroup.ps1.
    [string]$SqlAdminGroupName = 'grp-pim-sql-admins',
    [switch]$SkipSqlAdminGroup,
    # 2026-10-08 -- the deploy RECORDS the ring it sets in the environment's store (pim.Settings['UpdateState'],
    # kind 'deploy'), so the Manager header shows "ring N -- no update run yet" instead of "not recorded" until the
    # first nightly run. Never replaces a real run record. This switch turns it off.
    [switch]$SkipUpdateStateSeed,
    # 3.1.97 -- the NAME of PIM's own Key Vault, the only vault the updater's identity ever gets a right on. Not given = the one setup
    # recorded on the database job, else kv-pim-<token> of the SQL server's name; never "the one vault of the resource group".
    [string]$KeyVaultName = ''
)
#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $PSCommandPath
# REQUIREMENTS 100.41 / framework 12.17 NO-AZ: every Azure call below is ARM / Graph / registry REST through
# engine\_shared\PIM-ArmSetup.ps1 and PIM-Rest's ONE token client -- no az CLI, no module.
$solRootR = Split-Path -Parent (Split-Path -Parent $here)
# PIM-Rest only when not loaded yet: dot-sourcing it again resets its token cache (a caller's sign-in would be asked again).
if (-not (Get-Command Get-PimRestToken -ErrorAction SilentlyContinue)) { . (Join-Path $solRootR 'engine\_shared\PIM-Rest.ps1') }
if (-not (Get-Command Invoke-PimSetupArm -ErrorAction SilentlyContinue)) { . (Join-Path $solRootR 'engine\_shared\PIM-ArmSetup.ps1') }
if (-not (Get-Command Add-PimIuBodyTags -ErrorAction SilentlyContinue)) { . (Join-Path $solRootR 'engine\_shared\PIM-ArmContainerApps.ps1') }   # the tags invardia-image / invardia-code-version
. (Join-Path $here '_PimUpdateRing.ps1')                # ring + source enforcement, ARM-safe env writes
. (Join-Path $here '_PimSqlAdminGroup.ps1')             # the SQL admin group: membership for the updater identity
. (Join-Path $PSScriptRoot '_PimSignInIdentity.ps1')   # IDENTITY-MOVE-1: the identity an app / job signs in as
. (Join-Path $PSScriptRoot '_PimUpdaterIdentity.ps1')  # NEW-INSTALL-UPDATER-ID-1: a new install's updater is id-pim-updater from its first run
. (Join-Path $solRootR 'engine\_shared\PIM-UpdateNow.ps1')   # framework 8.18 UPDATE-NOW: the 15-minute cron + PIM_UPDATE_NIGHTLY_UTC

function Step($m) { Write-Host "==> $m" -ForegroundColor Cyan }
function Note($m) { Write-Host "    $m" -ForegroundColor DarkGray }
function Warn($m) { Write-Host "    $m" -ForegroundColor Yellow }

# WHO the REST calls run as: the identity a calling deploy already set up for PIM-Rest in this process (kept as it is),
# else Connect-PimSetupRest -- the Invardia Support app's REST session for this tenant, or the person signed in.
if (-not ("$($global:PIM_SetupRestMode)".Trim() -and (-not "$TenantId".Trim() -or "$($global:PIM_TenantId)".Trim() -ieq "$TenantId".Trim()))) {
    [void](Connect-PimSetupRest -SubscriptionId $SubscriptionId -TenantId $TenantId)
}

# CUSTOMER-TRUST-LAYER-1 fix round 1 (both reviews): this script writes the updater job with a FULL body. On PowerShell 7 the
# customer CA layer the job carries rides into that write (Add-PimCtLayerToResource); on Windows PowerShell 5.1 (it cannot
# carry it) the run is REFUSED here, before any write, when the layer is on any PIM app / job (Assert-PimCtSetupCanKeep).
. (Join-Path $solRootR 'engine\_shared\PIM-CustomerTrustState.ps1')
if ($PSVersionTable.PSVersion.Major -ge 7) { try { . (Join-Path $solRootR 'engine\_shared\PIM-CustomerTrust.ps1') } catch { Write-Verbose "customer CA library: $($_.Exception.Message)" } }
$ctArm = { param($m, $p, $b) if ("$m" -eq 'GET') { Invoke-PimSetupArm -Path $p -ApiVersion '2025-01-01' } else { Invoke-PimSetupArm -Method $m -Path $p -Body $b -ApiVersion '2025-01-01' } }
[void](Assert-PimCtSetupCanKeep -Arm $ctArm -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup)

$image = "$AcrName.azurecr.io/$ImageRepo" + ':' + $(if ("$ImageTag".Trim()) { "$ImageTag".Trim() } else { 'latest' })

Write-Host "`n=== PIM nightly updater ($JobName) ===" -ForegroundColor Cyan
Note "environment $EnvName / $ResourceGroup"
Note "job image    $image"
Note "rolls to     $(if ("$TargetImage".Trim()) { $TargetImage } else { '(nothing yet -- armed but idle)' })"
Note "cron         $Cron (UTC)"

# ---- 0. the image the job will run MUST EXIST --------------------------------------------------
# 🔴 A TAG THAT WAS NEVER BUILT PRODUCES A JOB THAT REPORTS "Unknown" FOREVER, AND SAYS WHY NOWHERE.
# The job is created happily -- ARM does not check that the image resolves -- then every execution
# fails to pull before any container starts, so there is no console log, no system log, and the
# execution status is "Unknown". That is indistinguishable from a missing AcrPull, which is how the
# first live install burned two rounds of diagnosis on the wrong cause: the tag passed to -ImageTag
# had simply never been built (the registry's newest was ten versions older).
# The deploy path already refuses to roll an image it cannot see; this installer did not inherit
# that check, because it was written as a separate script. Ask the registry BEFORE creating a job
# that cannot possibly run.
function Test-PimAcrTag {
    param([string]$Registry, [string]$Repository, [string]$Tag)
    # The tag LIST + a match in PowerShell, never a "show this one tag" read: absent is a legitimate answer here and that
    # form answers it with an ERROR (same reasoning as the deploy path). 100.41: the registry's own data plane over REST
    # (Get-PimAcrRepositoryTags: /acr/v1/<repo>/_tags, paged), the login server read from ARM in THIS subscription.
    # 🔴 "I COULD NOT READ THE REGISTRY" MUST NOT LOOK LIKE "THE TAG IS ABSENT". The tag list is a DATA-PLANE call, so
    # against a registry with public access off it fails from a deploy host outside the VNet. On the az path that failure
    # once arrived here AS A TAG LIST (az printed a "Username:" prompt on stdout), the match failed, and this returned
    # $false -- "the image does NOT exist" -- about an image built 90 seconds earlier (measured at a customer 2026-09-12).
    # Over REST an unreadable registry is an EMPTY list with the reason kept -- and empty is "cannot tell" ($null).
    $result = $null
    try {
        $ls = ''
        $reg = Get-PimArmAcr -SubscriptionId $SubscriptionId -Name $Registry -ErrorAsNull
        if ($reg) { $ls = "$($reg.properties.loginServer)".Trim() }
        $global:PimSetupRestLastError = ''
        $tags = @(Get-PimAcrRepositoryTags -Registry $Registry -Repository $Repository -LoginServer $ls | ForEach-Object { "$_".Trim() } | Where-Object { $_ })
        if ($tags.Count) { $result = [bool](@($tags) -contains "$Tag".Trim()) }   # empty = cannot see the registry -- NOT the same as absent
    } catch { $result = $null }
    return $result
}

$jobTag   = if ("$ImageTag".Trim()) { "$ImageTag".Trim() } else { 'latest' }
$jobTagOk = Test-PimAcrTag -Registry $AcrName -Repository $ImageRepo -Tag $jobTag
if ($jobTagOk -eq $false) {
    throw ("Deploy-PimUpdateJob: the job image '$image' does NOT exist in registry '$AcrName'. " +
           "Build that tag first (or pass an -ImageTag that is present). Installing the job against " +
           "a missing image gives you executions that report 'Unknown' and log nothing at all.")
}
elseif ($null -eq $jobTagOk) {
    # 🪤 Say WHY it could not be verified, and that this is expected on a private registry -- an
    # unexplained "NOT verified" on an otherwise clean deploy reads as something being wrong.
    Warn "could not list tags in '$AcrName' -- job image NOT verified (normal when the registry has"
    Warn "  no public endpoint: this host has no data-plane route to it). The image was pushed by the"
    Warn "  build step in this same run; the job will pull it from inside the environment."
}
else { Note "job image verified present in $AcrName" }

# 🔴 AND THE TAG MUST BE NEW ENOUGH TO CONTAIN THE UPDATER AT ALL.
# "the tag exists" is NOT "the tag can run this job". `update-job-entry.ps1` first shipped in
# 2.4.296, and 2.4.296-2.4.301 resolve the engine folder one directory too high (fixed in 2.4.302).
# So an image older than 2.4.302 produces an execution that fails instantly -- either because pwsh
# is handed a -File that does not exist in the image, or because the script cannot find the engine.
# 🪤 MEASURED THREE TIMES AT THE SAME CUSTOMER, on 2.4.290: two `Failed` executions diagnosed as a
# missing AcrPull, then a third after the tag-existence check above was added -- which passed it,
# because 2.4.290 exists. A check that asks the registry "is this there?" cannot answer "is this
# the right one?", and the failure looks identical from outside either way.
$script:PimUpdateJobMinImage = '2.4.302'
$parsedTag = $null
if ([version]::TryParse(($jobTag -replace '^v', ''), [ref]$parsedTag)) {
    if ($parsedTag -lt [version]$script:PimUpdateJobMinImage) {
        throw ("Deploy-PimUpdateJob: image tag '$jobTag' is too old to run this job. The updater " +
               "entry script first shipped in 2.4.296, and versions before $script:PimUpdateJobMinImage " +
               "cannot locate the engine inside the image -- every execution would fail immediately, " +
               "which is indistinguishable from a registry-permission problem. Build and pass " +
               "$script:PimUpdateJobMinImage or newer.")
    }
} else {
    Warn "image tag '$jobTag' is not a version number -- cannot check it is new enough to run this job"
    Warn "  (the updater entry script requires $script:PimUpdateJobMinImage or newer)."
}

# The same trap applies to what it ROLLS TO: an updater armed with an image nobody built will run
# nightly, fail the roll, and roll back -- quietly succeeding at doing nothing.
# 🔑 §55 EXCEPTION: with a source URL the environment BUILDS its own target, so the target is not
# expected to exist yet -- that is the entire point. Demanding it here would refuse the one
# configuration that lets a site with no build host update itself.
if ("$TargetImage".Trim() -and -not "$SourceUrlTemplate".Trim()) {
    $t = "$TargetImage".Trim()
    if ($t -match '^(?<srv>[^/]+)/(?<repo>.+):(?<tag>[^:]+)$' -and $Matches['srv'] -eq "$AcrName.azurecr.io") {
        $tgtOk = Test-PimAcrTag -Registry $AcrName -Repository $Matches['repo'] -Tag $Matches['tag']
        if ($tgtOk -eq $false) {
            throw ("Deploy-PimUpdateJob: the target image '$t' does NOT exist in registry '$AcrName'. " +
                   "The updater would roll the environment to an image that cannot be pulled.")
        }
        elseif ($tgtOk) { Note "target image verified present in $AcrName" }
    }
}

# ---- 1. create or update the Job ---------------------------------------------------------------
# 🪤 LIST, NOT SHOW. `job show` on a job that does not exist ERRORS -- and "it does not exist yet"
# is the NORMAL answer the first time this runs, so the very first line a customer saw was
# "az exit 1: ERROR: (ResourceNotFound)" during a completely healthy install. Same defect, same
# fix, as the image-tag probe in Invoke-PimDeployAll: ask "what is there", not "show me this one".
$jobNames = @(Get-PimArmAcaJobList -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -ErrorAsNull | ForEach-Object { "$($_.name)".Trim() })
$exists = @($jobNames | Where-Object { $_ -eq $JobName })
if (-not $exists) {
    # NEW-INSTALL-UPDATER-ID-1: "not there" now also decides the identity model, so it must be READ, never a list that failed (the call
    # above answers an unreadable group with an empty list). This one throws on anything but a real answer.
    $jobNames = @(Get-PimArmAcaJobList -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup | ForEach-Object { "$($_.name)".Trim() })
    $exists = @($jobNames | Where-Object { $_ -eq $JobName })
}

$envVars = @(
    "PIM_SubscriptionId=$SubscriptionId"
    "PIM_ResourceGroup=$ResourceGroup"
    "PIM_ManagerApp=$ManagerApp"
    "PIM_TickJobName=$TickJobName"
    "PIM_UpdateJobName=$JobName"
    "PIM_HOSTED=1"
)
if ("$AcrAgentPoolName".Trim()) { $envVars += "PIM_ACR_AGENT_POOL=$("$AcrAgentPoolName".Trim())" }
# The updater names this group when its identity is refused by SQL; only written when it is not the default.
if ("$SqlAdminGroupName".Trim() -and "$SqlAdminGroupName".Trim() -ne 'grp-pim-sql-admins') { $envVars += "PIM_SqlAdminGroupName=$("$SqlAdminGroupName".Trim())" }
if ("$TargetImage".Trim()) { $envVars += "PIM_UPDATE_TARGET_IMAGE=$("$TargetImage".Trim())" }
# §55. A bare version is the modern pin: ONE value, identical in every environment, instead of a
# registry-qualified reference that has to be rewritten per site. -TargetImage still works and
# still means what it meant.
if ("$TargetVersion".Trim())     { $envVars += "PIM_UPDATE_TARGET_VERSION=$("$TargetVersion".Trim())" }
# 🔴 PIM_UPDATE_SOURCE_URL IS NOT IN THE YAML ANY MORE, and neither are the ring or last-built. They are
# written over ARM REST after the job exists (Invoke-PimUpdateJobEnvWrites): the source carries a SAS,
# and every az/cmd.exe path has cut a SAS at its first '&' at least once (B9). And because
# `job update --yaml` REPLACES the env array, the plan below also puts back every PIM_UPDATE_* the job
# already carried (HOLD, LAST_GOOD, ...) -- a redeploy must never silently unfreeze or re-pin anything.

# ---- 0c. the RING and its SOURCE, decided BEFORE anything is changed ---------------------------
# The ARM caller the ring/env helpers take (same parameter shape as New-PimSubscriptionArmInvoker), over PIM-Rest's ONE
# token client -- pinned to this subscription's tenant by Connect-PimSetupRest above, so no az token and no az account read.
. (Join-Path $solRootR 'engine\_shared\PIM-SupportLegacyOwner.ps1')   # SUPPORT-STEP-ONLY-1: the one check before the database job is started
# right before every start of the database job below: throws a plain text when it may not be started
$dbJobFree = {
    $dbFree = Assert-PimDbInitJobFree -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -JobName $DbInitJobName `
                  -Arm { param($m, $p, $b) if ($null -ne $b) { Invoke-PimSetupArm -Method $m -Path $p -Body $b -ApiVersion '2025-01-01' } else { Invoke-PimSetupArm -Method $m -Path $p -ApiVersion '2025-01-01' } }
    if ($dbFree) { Note "database job: $dbFree" }
}
$armInvoker = {
    param([string]$Method = 'GET', [string]$Path, [object]$Body, [string]$ApiVersion, [switch]$All)
    Invoke-PimSetupArm -Method $Method -Path $Path -Body $Body -ApiVersion $ApiVersion -All:$All
}
$jobArmPath = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/jobs/$JobName"
$existingEnv = [ordered]@{}
if ($exists) {
    $existingJob = & $armInvoker -Method GET -Path $jobArmPath -ApiVersion $script:PimAcaApi
    $existingEnv = ConvertTo-PimJobEnvMap -Job $existingJob -ContainerName $JobName
    if (-not $existingEnv.Count) { $existingEnv = ConvertTo-PimJobEnvMap -Job $existingJob }
}

# ---- 0d. the STORE the updater's schema step must reach -- copied from the Manager ---------------
# 🔴 MEASURED 2026-09-13 on four live environments: this job carried no PIM_SqlServer, so its schema
# step logged "no local store" about environments running on Azure SQL -- a false sentence that read as
# a clean skip. The Manager is the authority on which store the environment uses: read it, copy it.
# NEW-INSTALL-UPDATER-ID-1 (3.1.97): new = id-pim-updater with its rights, made before the job; own = it already is; existing = kept as it is
$updMode = Get-PimUpdaterIdentityMode -Job $(if ($exists) { $existingJob } else { $null }) -SignIn $(if ($exists) { Get-PimSignInIdentity -Resource $existingJob } else { $null }) `
               -OtherUpdaterJobs @($jobNames | Where-Object { $_ -ne $JobName -and $_ -in @('ca-pim-update', 'caj-pim-updater') })
Note "updater identity: $($updMode.reason)"
$mgrObj = $null
try {
    $mgrObj = & $armInvoker -Method GET -ApiVersion $script:PimAcaApi `
                  -Path "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/containerApps/$ManagerApp"
} catch { Warn ("could not read $ManagerApp over ARM: " + (Hide-PimSasText "$($_.Exception.Message)")) }
$storePlan = Get-PimUpdateJobStorePlan -ManagerStore (Get-PimAcaStoreSettings -Resource $mgrObj) -ExistingEnv $existingEnv `
                 -UpdateJobName $JobName -ManagerApp $ManagerApp
Step 'store the updater checks the schema against'
foreach ($m in @($storePlan.messages)) {
    if ($storePlan.level -eq 'error') { Write-Host "    $m" -ForegroundColor Red } elseif ($m -match 'CHANGES') { Warn $m } else { Note $m }
}
# In the YAML as well as over ARM below: `job update --yaml` REPLACES the env array, so a value that
# lived only out-of-band would vanish on every redeploy until the ARM write put it back. The ARM write
# then reads every value back byte-for-byte.
foreach ($k in @($storePlan.writes.Keys)) { $envVars += "$k=$($storePlan.writes[$k])" }

# SEC-95 (SECAUDIT-1): INVARDIA IS THE DEFAULT SOURCE. A job that carries no PIM_UPDATE_SOURCE of its own, deployed without
# -UpdateSource, gets Invardia's signed releases (the Community channel when the address given is the Community one). A
# storage-container address is NOT used -- the updater would refuse it, and an updater that silently took unsigned archives
# is exactly what this closes. A redeploy of a job that already names a SIGNED source keeps it, unchanged.
# UPDATE-SIGNED-ONLY-1 (owner 2026-11-24): a job that still names the REMOVED unsigned source (pim-src / blob) is REFUSED here,
# before anything is created or changed -- keeping it would deploy an updater that refuses every run.
$exSrc = "$($existingEnv['PIM_UPDATE_SOURCE'])".Trim().ToLowerInvariant()
if (-not "$UpdateSource".Trim() -and $exSrc -in @('pim-src', 'blob')) {
    throw ("Deploy-PimUpdateJob: '$JobName' carries PIM_UPDATE_SOURCE=$exSrc -- " + (Get-PimUnsignedUpdateSourceRemovedReason) +
           ' (-UpdateSource Invardia or -UpdateSource InvardiaCommunity). Nothing was changed.')
}
if (-not "$UpdateSource".Trim() -and -not "$($existingEnv['PIM_UPDATE_SOURCE'])".Trim()) {
    $givenSrc = @("$SourceUrlTemplate".Trim(), "$($env:PIM_UPDATE_SOURCE_URL)".Trim(), "$($existingEnv['PIM_UPDATE_SOURCE_URL'])".Trim()) | Where-Object { $_ } | Select-Object -First 1
    $UpdateSource = $(if ("$givenSrc" -match '^https://([a-z0-9-]+\.)*invardia\.com/api/updates/[^/]+/community/') { 'InvardiaCommunity' } else { 'Invardia' })
    if ($givenSrc -and -not (Test-PimInvardiaUpdateSource -SourceUrl "$givenSrc")) {
        Warn 'update source: the storage-container address given is NOT used -- this updater takes signed releases from Invardia (the default).'
        Warn '  The unsigned storage-container update source was removed in this version -- only signed releases are taken.'
        $SourceUrlTemplate = ''
        if ("$($existingEnv['PIM_UPDATE_SOURCE_URL'])".Trim() -or "$($env:PIM_UPDATE_SOURCE_URL)".Trim()) {
            # the ring plan prefers the explicit template: point it at Invardia's address so the container link is not kept
            $SourceUrlTemplate = $(if ($UpdateSource -eq 'InvardiaCommunity') { 'https://invardia.com/api/updates/pim-manager/community/{version}' } else { 'https://invardia.com/api/updates/pim-manager/code/{version}/archive' })
        }
    }
    Note "update source: none named -- $UpdateSource (signed releases, the default)"
}
# §95.4: the update source. Written only when passed (a redeploy without it keeps PIM_UPDATE_SOURCE, preserved below).
# The Invardia job reads no archive URL, but the ring plan refuses a ring without a source template -- so an install with
# none gets Invardia's archive address as an INFORMATIONAL template (update-job-entry ignores it in Invardia mode).
if ($UpdateSource) {
    # COMMUNITY-INCLOUD-UPDATER: 'InvardiaCommunity' -> 'invardia-community' (the value update-job-entry reads), not a plain
    # lower-casing ('invardiacommunity' would be no source at all).
    $srcValue = $(if ($UpdateSource -eq 'InvardiaCommunity') { 'invardia-community' } else { $UpdateSource.ToLowerInvariant() })
    $envVars += "PIM_UPDATE_SOURCE=$srcValue"
    # informational for the ring plan (which refuses a ring without a template); update-job-entry reads the channel itself.
    # UPGRADE-TO-PRO-PATH-1: a job moved from the Community channel to Invardia's Pro channel (or back) gets the new channel's
    # address too -- never the old channel's address beside the new source (Get-PimUpdateSourceChannelTemplate, pure).
    $chTpl = Get-PimUpdateSourceChannelTemplate -UpdateSource $UpdateSource -GivenTemplate ("$SourceUrlTemplate".Trim() + "$($env:PIM_UPDATE_SOURCE_URL)".Trim()) -ExistingTemplate "$($existingEnv['PIM_UPDATE_SOURCE_URL'])"
    if ($chTpl) { $SourceUrlTemplate = $chTpl }
    Note "update source: $UpdateSource"
}
# framework 8.18 UPDATE-NOW: -Cron is the NIGHTLY time. The job keeps it as PIM_UPDATE_NIGHTLY_UTC ('HH:mm'), so the updater
# can tell its nightly slot from its 15-minute signal checks (engine/_shared/PIM-UpdateNow.ps1). A -Cron that is not a daily
# 'M H * * *' keeps its own cron and the marker 'none' = every execution a full run, as before.
# FIXED 2026-11-27 (3.1.72 final review F3, for 3.1.73): a re-run WITHOUT -Cron keeps the job's existing day pattern
# (Resolve-PimUpdateJobSetupCron) -- ⛔ SUPERSEDED: the default '0 3 * * *' replaced it and dropped PIM_UPDATE_NIGHTLY_DAYS.
$exCronText = ''; if ($exists -and $existingJob) { try { $exCronText = "$($existingJob.properties.configuration.scheduleTriggerConfig.cronExpression)" } catch { $exCronText = '' } }
$cronR = Resolve-PimUpdateJobSetupCron -Cron $Cron -CronGiven ($PSBoundParameters.ContainsKey('Cron')) -ExistingCron $exCronText `
             -ExistingNightlyUtc "$($existingEnv['PIM_UPDATE_NIGHTLY_UTC'])" -ExistingNightlyDays "$($existingEnv['PIM_UPDATE_NIGHTLY_DAYS'])"
if ("$($cronR.cron)" -ne "$Cron") { Note "cron         $($cronR.cron) (UTC) -- $($cronR.reason)" }
$Cron = "$($cronR.cron)"
$unCronPlan = Get-PimUpdateNowCronPlan -NightlyCron $Cron
$envVars += "PIM_UPDATE_NIGHTLY_UTC=$(if ($unCronPlan.ok) { $unCronPlan.nightlyUtc } else { 'none' })"
# 3.1.72 review N2/C2: a -Cron at one time on certain days (weekly '0 3 * * 0') keeps that day pattern as the CODE gate --
# the quarter-hour slots carry only the security check there (update-job-entry.ps1, Get-PimUpdaterRunKind -NightlyDays).
if ($unCronPlan.ok -and "$($unCronPlan.nightlyDays)" -ne (Get-PimUpdateNowEveryDay)) { $envVars += "PIM_UPDATE_NIGHTLY_DAYS=$($unCronPlan.nightlyDays)" }
# F3: an UNREADABLE kept day pattern is written back as it is (the code gate stays shut; -Cron fixes it), and said
elseif ("$($cronR.keepDaysRaw)".Trim()) { $envVars += "PIM_UPDATE_NIGHTLY_DAYS=$("$($cronR.keepDaysRaw)".Trim())"; Warn "PIM_UPDATE_NIGHTLY_DAYS '$("$($cronR.keepDaysRaw)".Trim())' cannot be read -- kept, CODE updates stay closed; pass -Cron to set a readable schedule" }
# IDENTITY-MOVE-1 line 7 (2026-11-09): a re-run KEEPS the identity the job signs in as. The env list above is built from
# scratch, so without this a re-run dropped PIM_ManagedIdentityClientId and put a moved updater back on its retired
# system identity (no rights left -> every update fails). The job's identities themselves are never changed by an update.
if ("$($existingEnv['PIM_ManagedIdentityClientId'])".Trim()) { $envVars += "PIM_ManagedIdentityClientId=$("$($existingEnv['PIM_ManagedIdentityClientId'])".Trim())" }
$yamlNames = @($envVars | ForEach-Object { ("$_" -split '=', 2)[0] })
if ($updMode.mode -eq 'new') { $yamlNames += 'PIM_ManagedIdentityClientId' }   # added to the job below, once the identity exists
# NEW-INSTALL-UPDATER-ID-1: the job remembers that its database user is not confirmed yet ('pending', 'ok' once it is read back), so a
# run that stopped in between is not taken for a finished one by the next
$updDbMark = "$($existingEnv['PIM_UPDATER_DB_USER'])".Trim()
$updDbMust = [bool]($updMode.mode -eq 'new' -or $updDbMark -eq 'pending')
if ($updDbMust -or $updDbMark) { $envVars += "PIM_UPDATER_DB_USER=$(if ($updDbMust) { 'pending' } else { $updDbMark })"; $yamlNames += 'PIM_UPDATER_DB_USER' }
# Throws -- before any create/update -- when no source can be resolved, or when the job carries a ring
# value that is not a ring and -UpdateRing was not passed.
$ringPlan = Get-PimUpdateJobRingPlan -ExistingEnv $existingEnv -UpdateRing $UpdateRing `
                -RingExplicit:($PSBoundParameters.ContainsKey('UpdateRing')) `
                -SourceUrlTemplate $SourceUrlTemplate -EnvSourceUrl "$($env:PIM_UPDATE_SOURCE_URL)" `
                -LastBuiltVersion $LastBuiltVersion -YamlManagedNames $yamlNames
Step "update ring $($ringPlan.ring)"
foreach ($m in @($ringPlan.messages)) { if ($m -match '(?i)CHANGES|default ring|KEPT|no query') { Warn $m } else { Note $m } }

# framework 8.18 UPDATE-NOW, the cron: every 15 minutes on the nightly minute's quarter-hours when UPDATE NOW is on for this
# environment (its ring is in Get-PimUpdateNowDefaultRings, or PIM_UPDATE_NOW=1 on the job), else the nightly cron itself.
# The updater converges its OWN cron to the same answer on its next full run (Invoke-PimUpdateNowSelfCronUpdate).
# SEC-PATCH-PIPELINE-1 pt 9 (Invardia 2026-11-27; SEC-LANE-1 G5 / IMAGE-30MIN-1): the quarter-hour cron ALWAYS -- the slots
# carry the security check, and security is not something an operator opts out of. PIM_UPDATE_NOW=0 stops only feature
# updates in those slots (the updater's quick check). (Was: off -> the nightly cron itself.)
$unEnabled = Test-PimUpdateNowEnabled -Ring "$($ringPlan.ring)" -Value "$($existingEnv['PIM_UPDATE_NOW'])"
$jobCron = if ($unCronPlan.ok) { $unCronPlan.quarterCron } else { "$Cron" }
Step 'schedule'
if ($unCronPlan.ok -and $unEnabled) { Note "update now is ON for ring $($ringPlan.ring): cron '$jobCron' -- the nightly update at $($unCronPlan.nightlyUtc) UTC, a seconds-long check on the other slots" }
elseif ($unCronPlan.ok) { Note "update now is off for ring $($ringPlan.ring): cron '$jobCron' -- the nightly update at $($unCronPlan.nightlyUtc) UTC; the other slots check for security (image-only) releases only" }
else { Warn $unCronPlan.reason }

$entry ='/app/PIM4EntraPS/tools/pim-engine/update-job-entry.ps1'

# 🔴 THE COMMAND IS AN ARRAY, NEVER A MULTI-TOKEN STRING. `az containerapp job create --command pwsh -NoProfile
# -File <x>` failed with "unrecognized arguments: -NoProfile -ExecutionPolicy Bypass -File ..." (first live install,
# 2026-09-09): az took only the FIRST token as the command. The az path then used a --yaml document; over ARM REST the
# job is the resource itself, and command/args are real JSON arrays in it (the shape the YAML existed to produce).
$envObj = Get-PimArmAcaEnv -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $EnvName -ErrorAsNull
$envId = if ($envObj) { "$($envObj.id)".Trim() } else { '' }
if (-not $envId) { throw "Deploy-PimUpdateJob: Container Apps environment '$EnvName' not found in $ResourceGroup." }
$location = "$($envObj.location)".Trim()

# 🔴 WHICH IDENTITY PULLS THE IMAGE -- and getting this wrong produces a job that runs, says
# NOTHING, and reports status "Unknown" forever.
# A SYSTEM-assigned identity does not exist until the job that owns it exists, so it cannot hold
# AcrPull at the moment of the first pull -- the job is created, immediately tries to pull, and
# fails before any container writes a line. Nothing appears in the console logs (no container) and
# nothing in the system logs either. Measured on the first two executions here, and the downlink
# job already carries this lesson in Build-PimDownlinkJobArgs.
# 🔑 SO REUSE THE IDENTITY THAT ALREADY PULLS THIS IMAGE. The Manager app is running the very
# image this job needs, from the very same registry, with a user-assigned identity that already
# holds AcrPull. Asking it which identity it uses is both correct and self-configuring -- no new
# parameter for the operator to know about, and no new role assignment to wait for.
if (-not "$RegistryIdentityResourceId".Trim()) {
    $mgrApp = Get-PimArmAcaApp -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $ManagerApp -ErrorAsNull
    $mgrRegId = if ($mgrApp) { "$(@($mgrApp.properties.configuration.registries)[0].identity)".Trim() } else { '' }
    if ($mgrRegId -and $mgrRegId -ne 'system') {
        $RegistryIdentityResourceId = $mgrRegId
        Note "registry identity inherited from $ManagerApp (it already pulls this image)"
    }
}

# NEW-INSTALL-UPDATER-ID-1: the identity and every right BEFORE the job exists. A right that cannot be given stops here, named -- there is
# then no job, so the same command again (-Resume) comes back to this point. Never a fall back to a system identity.
$newUpd = $null
$ownVault = ''
if ($updMode.mode -ne 'existing') {
    . (Join-Path $here '_PimSetupShared.ps1')                  # Grant-PimMiGraph / Get-PimUpdaterGraphAppRoles
    if (-not (Get-Command Get-PimSkvOwnVaultName -ErrorAction SilentlyContinue)) { . (Join-Path $solRootR 'engine\_shared\PIM-SecretsToKeyVault.ps1') }
    if (-not (Get-Command Get-PimSqlUpdaterLeastRoles -ErrorAction SilentlyContinue)) { . (Join-Path $solRootR 'engine\_shared\PIM-SqlAccess.ps1') }
    $dbJobNow = Get-PimArmAcaJob -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $DbInitJobName -ErrorAsNull
    $ownVault = Get-PimSkvOwnVaultName -Given $KeyVaultName -RecordedId "$((ConvertTo-PimJobEnvMap -Job $dbJobNow)['PIM_KeyVaultId'])" -SqlServer "$($storePlan.writes['PIM_SqlServer'])" -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup
    $regObj = Get-PimArmAcr -SubscriptionId $SubscriptionId -Name $AcrName -ErrorAsNull
    # named BEFORE anything is given, in every kind of run
    Step "$(Get-PimUpdaterIdentityName): the rights this run $(if ($WhatIfPreference) { 'would give' } else { 'gives' })$(if ($SkipRoleAssignment) { ' -- NONE in Azure or Microsoft Graph (-SkipRoleAssignment)' })"
    foreach ($al in @(Get-PimUpdaterRightsAnnounceLines -New:($updMode.mode -eq 'new') -KeyVaultName $ownVault -GraphNames @((Get-PimUpdaterGraphAppRoles).Keys) `
                          -AzureRows @(Get-PimUpdaterAzureRightsPlan -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -RegistryId "$(if ($regObj) { $regObj.id })" -OwnPull (-not "$RegistryIdentityResourceId".Trim())))) { Note "- $al" }
}
if ($updMode.mode -eq 'new' -and $WhatIfPreference) {
    Note "-WhatIf: would create $(Get-PimUpdaterIdentityName) and give it these rights, each read back, then create the job signing in as it (no system-assigned identity)"
} elseif ($updMode.mode -eq 'new') {
    Step "the updater's own identity $(Get-PimUpdaterIdentityName) and its rights"
    $newUpd = Invoke-PimNewUpdaterIdentity -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Location $location -TenantId $TenantId `
                  -RegistryId "$(if ($regObj) { $regObj.id })" -OwnPull (-not "$RegistryIdentityResourceId".Trim()) -SkipRights:$SkipRoleAssignment
    if ($newUpd.principalId -and -not $SkipRoleAssignment) {
        $kvRight = Invoke-PimNewUpdaterVaultRight -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Location $location -SolutionRoot $solRootR -KeyVaultName $ownVault
        switch ($kvRight.state) {
            'given'   { $newUpd.given = @($newUpd.given) + $kvRight.text }
            'missing' { $newUpd.missing = @($newUpd.missing) + $kvRight.text; $newUpd.ok = $false }
            'later'   { Note $kvRight.text }
            default   { Warn $kvRight.text }
        }
    }
    foreach ($g in @($newUpd.given)) { Note "given + read back: $g" }
    if ($SkipRoleAssignment) { Warn "-SkipRoleAssignment: $(Get-PimUpdaterIdentityName) got no right from this run" }
    if (-not $newUpd.ok) {
        throw ("Deploy-PimUpdateJob: $(Get-PimUpdaterIdentityName) did not get: " + (@($newUpd.missing) -join '; ') + ". The updater job was NOT created. " +
               'Fix that right (or run it as an account that may give it), then run the same command again (an installation: with -Resume).')
    }
    $envVars += "PIM_ManagedIdentityClientId=$($newUpd.clientId)"
} elseif ($updMode.mode -eq 'own' -and -not $SkipRoleAssignment -and -not $WhatIfPreference) {
    # a re-run REPAIRS the one vault right (the person running setup gives it; the updater never gives a right itself)
    $kvRight = Invoke-PimNewUpdaterVaultRight -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Location $location -SolutionRoot $solRootR -KeyVaultName $ownVault
    if ($kvRight.state -eq 'given') { Note "in place, read back: $($kvRight.text)" } elseif ($kvRight.state -eq 'later') { Note $kvRight.text } else { Warn "NOT in place: $($kvRight.text)" }
}

$jobIdentity = @{ type = 'SystemAssigned' }
$jobRegistry = @{ server = "$AcrName.azurecr.io"; identity = 'system' }
if ($newUpd) {
    # NEW-INSTALL-UPDATER-ID-1: its own identity (and the image-pull identity when there is one) -- NO system-assigned identity
    $ownId = New-PimUpdaterJobIdentity -OwnIdentityId $newUpd.resourceId -PullIdentityId "$RegistryIdentityResourceId" -RegistryServer "$AcrName.azurecr.io"
    $jobIdentity = $ownId.identity; $jobRegistry = $ownId.registry
} elseif ("$RegistryIdentityResourceId".Trim()) {
    # SystemAssigned as well: the system identity is what gets Contributor to ROLL, while the
    # user-assigned one PULLS. Two identities, two jobs, neither able to do the other's.
    $jobIdentity = @{ type = 'SystemAssigned,UserAssigned'; userAssignedIdentities = @{ "$("$RegistryIdentityResourceId".Trim())" = @{} } }
    $jobRegistry = @{ server = "$AcrName.azurecr.io"; identity = "$("$RegistryIdentityResourceId".Trim())" }
} else {
    Warn 'no registry identity found: the job will pull as its SYSTEM identity, which cannot hold AcrPull'
    Warn '  until after the job exists -- so the FIRST execution will fail to pull. AcrPull is granted'
    Warn '  below and the next execution will succeed; pass -RegistryIdentityResourceId to avoid the gap.'
}
$jobEnv = @($envVars | ForEach-Object { $kv = "$_" -split '=', 2; @{ name = $kv[0]; value = $kv[1] } })

# 🔴 THE IDENTITY BLOCK BELONGS TO CREATE ONLY.
# An update carrying an identity block failed with
#     (FailedIdentityOperation) ... "The request format was unexpected : Request requires
#     identities to be assigned."
# because the update path does not accept an identity assignment inside the document -- identity is
# established at CREATE and changed afterwards with an identity assignment of its own (Set-PimArmAcaJobIdentity
# below). Measured on the third live install (az `job update --yaml`); the ARM PATCH this sends is the same request.
$jobResource = @{
    location   = $location
    properties = @{
        environmentId = $envId
        configuration = @{
            triggerType           = 'Schedule'
            replicaTimeout        = 604800   # framework 12.24 JOB-RUN-LIMIT: 7 days
            replicaRetryLimit     = 0
            scheduleTriggerConfig = @{ cronExpression = "$jobCron"; parallelism = 1; replicaCompletionCount = 1 }
            registries            = @($jobRegistry)
        }
        template = @{
            containers = @(@{
                name      = $JobName
                image     = $image
                command   = @('pwsh')
                args      = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $entry)
                env       = $jobEnv
                resources = @{ cpu = 0.5; memory = '1.0Gi' }
            })
        }
    }
}
if (-not $exists) { $jobResource.identity = $jobIdentity }
# the customer CA layer this job carries now rides into the write (a REFUSED throw = nothing is written)
if ($exists) { $jobResource = Add-PimCtLayerToResource -Arm $ctArm -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $JobName -Resource $jobResource }
# its tags invardia-image / invardia-code-version in the same write (the image's own version tag; every other tag stays)
$jobResource = Add-PimIuBodyTags -Method PUT -Path ((Get-PimIuResourceId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Kind job -Name $JobName) + "?api-version=$(Get-PimSetupApiVersion aca)") -Body $jobResource -ManagerImage $image -ManagerCode $jobTag

# 🔴 AN ARM OPERATION ALREADY IN FLIGHT IS NOT A FAILURE -- IT IS A WAIT.
# Measured on the second live install: the first attempt created the job and then errored on a
# later step, and the re-run died with
#     (ContainerAppsJobOperationInProgress) Cannot modify a container apps job ... because there
#     is an active provisioning operation in progress.
# Re-running a deploy immediately after one that stopped part-way is the NORMAL recovery, and it
# is precisely when this happens. An idempotent installer that cannot be run twice in a row is not
# idempotent. Wait for the job to go idle first, then retry the call itself on the same error --
# the same bounded-backoff shape this repo already uses for Graph replication (BUG-44).
function Get-PimUpdJobState {
    param([string]$Name)
    $j = Get-PimArmAcaJob -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $Name -ErrorAsNull
    $st = ''
    if ($j) { $st = "$($j.properties.provisioningState)".Trim() }
    $st
}
function Wait-PimJobIdle {
    param([string]$Name, [int]$TimeoutSeconds = 300)
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        $st = Get-PimUpdJobState -Name $Name
        if (-not $st) { return 'Absent' }                       # not created yet -- nothing to wait for
        if ($st -notmatch '(?i)InProgress|Deleting|Waiting') { return $st }
        Note "  an operation is still in progress ($st) -- waiting"
        Start-Sleep -Seconds 10
    }
    return 'TimedOut'
}

$action = if ($exists) { 'update' } else { 'create' }
if ($exists) {
    [void](Wait-PimJobIdle -Name $JobName)
    # An EXISTING job keeps whatever identity it has; if the registry identity we resolved is
    # not attached yet, attach it the only way the update path allows.
    if ("$RegistryIdentityResourceId".Trim()) {
        $curJob = Get-PimArmAcaJob -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $JobName -ErrorAsNull
        $attached = if ($curJob -and $curJob.identity -and $curJob.identity.userAssignedIdentities) { ($curJob.identity.userAssignedIdentities | ConvertTo-Json -Depth 5 -Compress) } else { '' }
        if ("$attached" -notmatch [regex]::Escape("$RegistryIdentityResourceId".Trim())) {
            if ($PSCmdlet.ShouldProcess($JobName, 'attach the registry identity to the existing job')) {
                Step 'attach the registry identity to the existing job'
                try { [void](Set-PimArmAcaJobIdentity -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $JobName -UserAssigned "$("$RegistryIdentityResourceId".Trim())") }
                catch { Write-Verbose "registry identity assignment: $($_.Exception.Message)" }
                [void](Wait-PimJobIdle -Name $JobName)
            }
        }
    }
}
if ($PSCmdlet.ShouldProcess($JobName, "$action the nightly update job")) {
    Step "$action $JobName$(if ($exists) { ' (already exists)' })"
    $ok = $false
    $jobErr = ''
    foreach ($wait in @(0, 15, 30, 60)) {
        if ($wait) { Note "  retrying in ${wait}s"; Start-Sleep -Seconds $wait }
        $jobErr = ''
        try { [void](Set-PimArmAcaJob -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $JobName -Resource $jobResource -Create:(-not $exists)) }
        catch { $jobErr = "$($_.Exception.Message)" }
        if (-not $jobErr) { $ok = $true; break }
        Warn ("  the job $action was refused: " + (Hide-PimSasText $jobErr))
        # Only the in-flight-operation case is worth retrying; anything else is a real failure
        # and retrying it just delays the report.
        $st = Get-PimUpdJobState -Name $JobName
        if ($st -notmatch '(?i)InProgress|Waiting' -and $jobErr -notmatch '(?i)OperationInProgress|active provisioning operation') { break }
    }
    if (-not $ok) { throw "Deploy-PimUpdateJob: the container apps job $action FAILED for $JobName ($(Hide-PimSasText $jobErr))." }
}

# ---- 1b. ring, source, last-built (+ everything the YAML would have dropped) -- over ARM ---------
if (-not $WhatIfPreference) {
    Step "write the update ring ($($ringPlan.ring)), its source and the store over ARM REST (never through az/cmd.exe: B9)"
    $allWrites = [ordered]@{}
    foreach ($k in @($ringPlan.writes.Keys))  { $allWrites["$k"] = $ringPlan.writes[$k] }
    foreach ($k in @($storePlan.writes.Keys)) { $allWrites["$k"] = $storePlan.writes[$k] }
    $wr = Invoke-PimUpdateJobEnvWrites -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -JobName $JobName `
              -Writes $allWrites -ContainerName $JobName -ArmInvoker $armInvoker
    Note ("written + read back: " + $(if ($wr.written.Count) { $wr.written -join ', ' } else { '(nothing -- already correct)' }))
    if ($wr.skipped.Count) { Note ("already correct: " + ($wr.skipped -join ', ')) }
} else {
    Note ("-WhatIf: would write over ARM: " + ((@($ringPlan.writes.Keys) + @($storePlan.writes.Keys)) -join ', '))
}

# 100.41 -- the job identity and its Azure roles over ARM REST (az role assignment list/create, az containerapp job show).
function Get-PimUpdJobPrincipal {
    param([string]$Name)
    $j = Get-PimArmAcaJob -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $Name -ErrorAsNull
    # IDENTITY-MOVE-1 (2026-11-09): the identity the updater SIGNS IN AS (id-pim-updater after the move) -- a re-run (the
    # advised fix) granted Contributor, the Graph updater set and SQL to the retired system identity before
    $oid = ''
    if ($j) { $oid = Get-PimSignInPrincipalId -Resource $j }
    $oid
}
function Get-PimUpdJobRoleNames {
    # the role NAMES the principal holds AT -Scope (az's default; inherited ones do not count). Unreadable = none.
    param([string]$PrincipalId, [string]$Scope)
    $names = @()
    try { $names = @(Get-PimArmRoleAssignments -SubscriptionId $SubscriptionId -PrincipalId $PrincipalId -Scope $Scope | ForEach-Object { "$($_.roleDefinitionName)" }) } catch { $names = @() }
    $names
}
function Add-PimUpdJobRole {
    # best effort, as the az call was: every caller READS THE ROLE BACK and decides from that, not from this call.
    param([string]$PrincipalId, [string]$Role, [string]$Scope)
    try { [void](New-PimArmRoleAssignment -SubscriptionId $SubscriptionId -PrincipalId $PrincipalId -PrincipalType ServicePrincipal -Role $Role -Scope $Scope) }
    catch { Write-Verbose "role assignment $Role @ ${Scope}: $($_.Exception.Message)" }
}

# ---- 2. the identity must be allowed to ROLL ---------------------------------------------------
# 🔴 WITHOUT THIS THE JOB RUNS NIGHTLY AND CHANGES NOTHING, reporting an ARM 403 into a log nobody
# reads. Contributor on the RESOURCE GROUP is the smallest role that can PATCH a container app and
# a job; it is scoped to this environment's own resource group and nothing wider.
# NEW-INSTALL-UPDATER-ID-1: a new install's identity got its rights (and their read-back) before the job was created -- nothing here.
if (-not $SkipRoleAssignment -and -not $WhatIfPreference -and -not $newUpd) {
    $mi = Get-PimUpdJobPrincipal -Name $JobName
    if (-not $mi) {
        Warn 'could not read the job managed identity -- grant Contributor on this resource group by hand, or the nightly roll will 403.'
    } else {
        $scope = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup"
        $has = @(Get-PimUpdJobRoleNames -PrincipalId $mi -Scope $scope) |
               Where-Object { "$_".Trim() -in @('Contributor','Owner') }
        if ($has) { Note "identity already holds $($has -join ', ') on the resource group" }
        else {
            Step 'grant the job identity Contributor on this resource group'
            Add-PimUpdJobRole -PrincipalId $mi -Role Contributor -Scope $scope
            # 🪤 Read it back. A role assignment that silently failed is indistinguishable from one
            # that worked until the first nightly run 403s at 03:00 -- see the deploy path's own
            # history of creates that were trusted rather than verified.
            $after = @(Get-PimUpdJobRoleNames -PrincipalId $mi -Scope $scope) |
                     Where-Object { "$_".Trim() -in @('Contributor','Owner') }
            if ($after) { Note 'granted + verified' }
            else { Warn 'the role assignment did NOT take. The nightly roll will fail with 403 until it is granted.' }
        }

        # 🔴 AND AcrPull ON THE REGISTRY -- what the job needs to START, as opposed to what it
        # needs to DO. Contributor on the resource group lets it roll apps; it does not let it pull
        # its own image. Granting only the first produced a job that ran twice, wrote nothing to any
        # log table, and reported "Unknown": there was no container to write anything.
        # This is belt-and-braces when the registry identity was inherited above (that one already
        # holds AcrPull), and it is the ONLY thing that makes the system-identity fallback work at
        # all -- from its second execution onward.
        # 🔴 §55 -- BUILDING NEEDS MORE THAN PULLING. Scheduling a build in the registry is a
        # CONTROL-PLANE write on the registry resource, so AcrPull is not enough: the identity
        # needs Contributor there. It already gets Contributor on the RESOURCE GROUP above, which
        # covers a registry living in that group -- but an environment whose registry sits in a
        # different resource group would pass every check here and then fail its first build with
        # a 403, at 03:00, in a customer tenant.
        if ("$($ringPlan.sourceUrl)".Trim()) {
            $acrObj = Get-PimArmAcr -SubscriptionId $SubscriptionId -Name $AcrName -ErrorAsNull
            $acrGroup = if ($acrObj) { (Get-PimArmIdPart -Id "$($acrObj.id)" -Segment 'resourceGroups') } else { '' }
            if ($acrGroup -and $acrGroup -ne $ResourceGroup) {
                # 🔴 §55.3 -- GRANT IT, DO NOT WARN ABOUT IT.
                # This used to print three yellow lines and carry on reporting success. A warning
                # at install time is read once, by someone who is watching; the 403 it predicts
                # arrives at 03:00 in a customer tenant, unattended, and the install that caused it
                # said OK. An installer that can see the exact missing grant and does not make it is
                # handing the operator a bug with a receipt.
                Step "grant the job identity Contributor on registry '$AcrName' (it lives in '$acrGroup', not '$ResourceGroup')"
                $acrScope = if ($acrObj) { "$($acrObj.id)".Trim() } else { '' }
                if (-not $acrScope) {
                    Warn "registry '$AcrName' could not be resolved -- cannot grant build rights; the first nightly build will 403."
                } else {
                    $hasBuild = @(Get-PimUpdJobRoleNames -PrincipalId $mi -Scope $acrScope) |
                                Where-Object { "$_".Trim() -in @('Contributor','Owner') }
                    if ($hasBuild) { Note "identity already holds $($hasBuild -join ', ') on the registry" }
                    else {
                        Add-PimUpdJobRole -PrincipalId $mi -Role Contributor -Scope $acrScope
                        # 🔑 VERIFY. A role assignment that did not take looks exactly like one that
                        # did from here, and the difference only surfaces on the first build.
                        $buildAfter = @(Get-PimUpdJobRoleNames -PrincipalId $mi -Scope $acrScope) |
                                      Where-Object { "$_".Trim() -in @('Contributor','Owner') }
                        if ($buildAfter) { Note 'build rights granted + verified on the registry' }
                        else {
                            Warn "could NOT grant Contributor on '$AcrName' (in '$acrGroup')."
                            Warn '  This job builds its own image, which is a control-plane write on the registry.'
                            Warn '  Grant it there, or the first nightly build will 403 after this install reports success.'
                        }
                    }
                }
            } else {
                Note 'build rights: Contributor on this resource group covers the registry in it'
            }
        }

        $acrIdObj = Get-PimArmAcr -SubscriptionId $SubscriptionId -Name $AcrName -ErrorAsNull
        $acrId = if ($acrIdObj) { "$($acrIdObj.id)".Trim() } else { '' }
        # NEW-INSTALL-UPDATER-ID-1: id-pim-updater pulls nothing itself when the job pulls with the image-pull identity -- no AcrPull then
        $ownJobPull = "$(@($existingJob.properties.configuration.registries)[0].identity)".Trim()
        if ($updMode.mode -eq 'own' -and $ownJobPull -and $ownJobPull -notmatch "(?i)/$([regex]::Escape((Get-PimUpdaterIdentityName)))$") {
            Note "the image is pulled with $(($ownJobPull -split '/')[-1]) -- $(Get-PimUpdaterIdentityName) needs no AcrPull"
        } elseif (-not $acrId) {
            Warn "registry '$AcrName' not found in this subscription -- cannot grant AcrPull; the job may be unable to pull its image."
        } else {
            $hasPull = @(Get-PimUpdJobRoleNames -PrincipalId $mi -Scope $acrId) |
                       Where-Object { "$_".Trim() -in @('AcrPull','Contributor','Owner') }
            if ($hasPull) { Note "identity already holds $($hasPull -join ', ') on the registry" }
            else {
                Step 'grant the job identity AcrPull on the registry'
                Add-PimUpdJobRole -PrincipalId $mi -Role AcrPull -Scope $acrId
                $pullAfter = @(Get-PimUpdJobRoleNames -PrincipalId $mi -Scope $acrId) |
                             Where-Object { "$_".Trim() -in @('AcrPull','Contributor','Owner') }
                if ($pullAfter) { Note 'AcrPull granted + verified' }
                else { Warn 'AcrPull did NOT take -- the job will not be able to pull its image and will report status Unknown.' }
            }
        }
    }
}

# ---- 2-bis. DBINIT-MEMBERSHIP (framework 4.5 point 5; owner 2026-11-05 "Grant updater the right") -- the updater's ----
# Graph application permissions (READ rights for its membership REPORT -- SECURE-WEB-1, 3.1.26: no PIM-for-Groups write right;
# setup sets the database job identity's permanent direct membership once). THE ONE LIST: Get-PimUpdaterGraphAppRoles (engine/_shared/PIM-UpdaterGraphRoles.ps1),
# granted through the same idempotent, tenant-pinned grant as the engine set (Grant-PimMiGraph -RoleSet Updater). A refusal
# is said with what is missing -- the updater then reports it on every run (it never grants itself).
if (-not $SkipRoleAssignment -and -not $WhatIfPreference -and -not $newUpd) {
    $updGraphOid = Get-PimUpdJobPrincipal -Name $JobName
    if (-not $updGraphOid) { Warn 'could not read the job managed identity -- its Graph permissions (Get-PimUpdaterGraphAppRoles) are not granted; the updater reports them as missing' }
    else {
        try {
            . (Join-Path $here '_PimSetupShared.ps1')                  # Grant-PimMiGraph / Get-PimGraphAppRoleMap -RoleSet Updater
            Step "grant the job identity its Graph permissions ($(@((Get-PimUpdaterGraphAppRoles).Keys) -join ', '))"
            Grant-PimMiGraph -MiObjectId $updGraphOid -SubscriptionId $SubscriptionId -ExpectedTenantId $TenantId -RoleSet Updater
            Note 'updater Graph permissions granted + read back'
        } catch {
            Warn "the updater's Graph permissions were NOT granted ($($_.Exception.Message)) -- the updater then cannot read some of what it reports (it names what is missing on every run); a Privileged Role Administrator grants: $(try { @((Get-PimUpdaterGraphAppRoles).Keys) -join ', ' } catch { 'the list in engine/_shared/PIM-UpdaterGraphRoles.ps1' })"
        }
    }
}

# ---- 2c. the updater's DATABASE USER -- the tick's grant path, not a new one ---------------------
# 🔴 Copying PIM_SqlServer is half of it: the schema step connects as THIS job's managed identity, and an
# identity with no contained user gets "Login failed for user <token-identified principal>" -- which the
# updater correctly turns into "NOT ROLLING", every night. Same helpers as the tick (Setup-PimContainers):
# Resolve-PimMiAppId, then Grant-PimMiSql on public SQL, or the in-cloud bootstrap job on private SQL.
$sqlGrantProblem = ''
# ---- 2a. 2026-10-08 -- HOW the ring this deploy sets is recorded in the store (step 4a writes it) ---------------
# Decided here so that, on private SQL, the seed can ride the bootstrap-job run the grant below may start anyway.
$seedDbInitExists = $false
if ($SqlPrivate -and -not $SkipUpdateStateSeed -and -not $WhatIfPreference) {
    $seedDbInitExists = [bool](@(Get-PimArmAcaJobList -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -ErrorAsNull | ForEach-Object { "$($_.name)" }) |
                               Where-Object { "$_".Trim() -eq $DbInitJobName })
}
$seedPlan = Get-PimUpdateStateSeedPlan -Skip ([bool]$SkipUpdateStateSeed) -WhatIf ([bool]$WhatIfPreference) `
                -HasStore ([bool]($storePlan.hasStore -and $storePlan.writes.Contains('PIM_SqlServer'))) -Ring "$($ringPlan.ring)" `
                -SqlPrivate ([bool]$SqlPrivate) -DbInitJobExists $seedDbInitExists `
                -UseSignedInAccount ([bool]($UseSignedInAccount -and "$TenantId".Trim())) `
                -HaveCertCredential ([bool]("$SqlAdminClientId".Trim() -and "$SqlAdminCertThumbprint".Trim() -and "$TenantId".Trim())) `
                -UpdateJobName $JobName -DbInitJobName $DbInitJobName
$seedVersion = if ("$LastBuiltVersion".Trim()) { "$LastBuiltVersion".Trim() }
               elseif ("$TargetVersion".Trim()) { "$TargetVersion".Trim() }
               elseif ($ringPlan.writes.Contains('PIM_UPDATE_LAST_BUILT')) { "$($ringPlan.writes['PIM_UPDATE_LAST_BUILT'])" }
               elseif ("$TargetImage" -notmatch '@' -and "$TargetImage" -match ':(?<t>[^:/]+)$') { $Matches['t'] } else { '' }   # an image by digest names no version: unknown, never the digest's hex
$seedInfo = [ordered]@{
    environment      = $ResourceGroup
    ring             = "$($ringPlan.ring)"
    source           = (Get-PimUpdateStateSeedSource -UpdateSource "$UpdateSource" -ExistingEnv $existingEnv -SourceUrl "$($ringPlan.sourceUrl)")
    installedVersion = $seedVersion
    hold             = [bool]("$($existingEnv['PIM_UPDATE_HOLD'])".Trim() -eq '1')
    configuredUtc    = [datetime]::UtcNow.ToString('o')
}
$seedRode = $false     # set when the seed went in with the grant's bootstrap-job run
# ---- 2b. 2026-09-15 -- THE SQL ADMIN GROUP: the updater identity joins it -------------------------
# 🔑 Where the server's Entra admin is the SQL admin group, membership IS the database access -- no
# contained user, no SQL connection from this host, and it works the same on public and private SQL.
# Measured live 2026-09-15 on two tenants: a managed identity that is a member of the admin group logs in
# and runs the schema DDL. MEMBERS ONLY: this never creates the group or moves the admin, so running it
# against an environment still on a single-principal admin changes nothing (it says so).
$groupMember = $false
# PIM 100.156 B (framework 12.23 P5): whether the updater joins the group at all is the ONE switch
# Get-PimSqlAdminGroupKeepsUpdater (_PimSqlAdminGroup.ps1) -- $false since OWNER DECISION d4a324be (2026-12-01): the updater
# never joins; it gets its own contained user (pim_updater + db_ddladmin + db_owner on PIM's database) in the next step, and
# an updater an earlier version put in the group leaves it in step 2c once that user is read back.
$keepsUpdater = [bool](Get-PimSqlAdminGroupKeepsUpdater)
if (-not $keepsUpdater -and -not $WhatIfPreference -and $storePlan.hasStore -and $updMode.mode -eq 'existing') {
    Note "SQL admin group '$SqlAdminGroupName': the updater is NOT made a member -- it reaches the store as its own contained user, db_owner on PIM's database (owner decision d4a324be)"
}
# d4a324be MIGRATION, part 1 (an EXISTING install): is the updater still a standing member? READ ONLY here. When it is, the
# database user step below must PROVE its db_owner user in THIS run (granted + read back) before step 2c takes it out of
# the group -- never the other way round. $null = not readable / not asked (nothing is removed then).
$updDbOwnerProof = $null
$updExitCtx = $null
$updExitKept = ''
$updOwnDbFailed = $false     # NEW-INSTALL-UPDATER-ID-1: id-pim-updater's database user is not confirmed -> the step fails at the end
$updOwnDbOk = $false
if (-not $keepsUpdater -and -not $WhatIfPreference -and -not $SkipSqlAdminGroup -and $storePlan.hasStore -and $storePlan.writes.Contains('PIM_SqlServer')) {
    try {
        $invX = New-PimSqlAdminGroupInvokers -SubscriptionId $SubscriptionId
        $srvX = Resolve-PimSqlServerFromFqdn -Arm $invX.Arm -SubscriptionId $SubscriptionId -Server "$($storePlan.writes['PIM_SqlServer'])"
        $oidX = Get-PimUpdJobPrincipal -Name $JobName
        if ($srvX -and "$oidX".Trim()) {
            $msX = Get-PimUpdaterAdminGroupMembership -Graph $invX.Graph -Arm $invX.Arm -SubscriptionId $SubscriptionId -SqlResourceGroup $srvX.resourceGroup `
                       -SqlServerName $srvX.name -UpdaterObjectId "$oidX".Trim() -GroupName $SqlAdminGroupName
            $updExitCtx = @{ inv = $invX; srv = $srvX; oid = "$oidX".Trim(); member = $msX.member }
            if ($msX.member -eq $true) { Note "the updater identity is still a member of '$($msX.groupName)' -- its own db_owner user is granted and read back first, then it leaves the group (d4a324be)" }
        }
    } catch { Warn "the updater's SQL admin group membership was not read: $($_.Exception.Message) -- nothing will be removed" }
}
if ($keepsUpdater -and -not $WhatIfPreference -and -not $SkipSqlAdminGroup -and $storePlan.hasStore -and $storePlan.writes.Contains('PIM_SqlServer')) {
    Step "SQL admin group '$SqlAdminGroupName' -- the updater identity"
    try {
        $inv = New-PimSqlAdminGroupInvokers -SubscriptionId $SubscriptionId
        $srvRes = Resolve-PimSqlServerFromFqdn -Arm $inv.Arm -SubscriptionId $SubscriptionId -Server "$($storePlan.writes['PIM_SqlServer'])"
        if (-not $srvRes) { throw "SQL server '$($storePlan.writes['PIM_SqlServer'])' is not in subscription $SubscriptionId." }
        $gr = Invoke-PimSqlAdminGroupStep -Graph $inv.Graph -Arm $inv.Arm -TenantId $inv.TenantId -SubscriptionId $SubscriptionId `
                  -ResourceGroup $ResourceGroup -SqlResourceGroup $srvRes.resourceGroup -SqlServerName $srvRes.name `
                  -GroupName $SqlAdminGroupName -UpdateJobName $JobName -Mode membersOnly -NoDiscovery
        Write-PimSqlAdminGroupReport -Result $gr
        if ($gr.ok -and -not $gr.blocked) {
            $groupMember = $true
            Note "the updater identity is a member of '$SqlAdminGroupName', the Entra admin of $($srvRes.name) -- its schema step can log in"
        } elseif ($gr.ok) {
            Note 'not on the group model -- the updater reaches SQL through its contained database user (next step)'
        } else {
            # SEC-32: the SQL admin group is created ROLE-ASSIGNABLE (tier 0). Only a Privileged Role Administrator -- or an
            # identity holding Graph RoleManagement.ReadWrite.Directory -- can change its members, and a deploy identity
            # normally holds neither. Say THAT, so the fallback reads as the designed path and not as a broken deploy.
            $why = if ($gr.roleAssignable -eq $true -or $gr.permissionDenied) {
                "'$SqlAdminGroupName' is ROLE-ASSIGNABLE (tier 0): only a Privileged Role Administrator or an identity with RoleManagement.ReadWrite.Directory can add members, and this deploy identity cannot"
            } else { "membership could not be added ($(@($gr.problems) -join '; '))" }
            Warn "the updater identity was NOT made a member of '$SqlAdminGroupName' -- $why. It reaches SQL through its own contained database user instead (next step). To use the group model, have a Privileged Role Administrator add it to the group."
        }
    } catch {
        Warn "SQL admin group step skipped: $($_.Exception.Message) -- the contained-user step below still runs"
    }
}
if (-not $WhatIfPreference -and $storePlan.hasStore) {
    $haveCred = [bool]("$SqlAdminClientId".Trim() -and "$TenantId".Trim() -and ("$SqlAdminCertThumbprint".Trim() -or "$SqlAdminClientSecret".Trim()))
    if ($UseSignedInAccount -and "$TenantId".Trim()) { $haveCred = $true }   # 71.33
    $dbInitExists = $false
    if ($SqlPrivate) {
        $dbInitExists = [bool](@(Get-PimArmAcaJobList -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -ErrorAsNull | ForEach-Object { "$($_.name)" }) |
                               Where-Object { "$_".Trim() -eq $DbInitJobName })
    }
    $grantPlan = Get-PimUpdaterSqlGrantPlan -HasStore $true -SqlPrivate ([bool]$SqlPrivate) -HaveAdminCredential $haveCred `
                    -DbInitJobExists $dbInitExists -UpdateJobName $JobName -DbInitJobName $DbInitJobName
    Step "database user for $JobName ($($grantPlan.action))"
    if ($grantPlan.action -in @('infra', 'manual') -and ($groupMember -or ($updExitCtx -and $updExitCtx.member -eq $true))) {
        # Group membership already gives the updater its database access; a contained user is not needed NOW. d4a324be: an
        # updater an earlier version put in the group keeps it (no db_owner user can be granted and read back from here),
        # so step 2c leaves it a member and says so.
        Note "no contained user granted from here ($($grantPlan.action)) -- the updater is (still) a member of '$SqlAdminGroupName'; it leaves the group once its own db_owner user is granted and read back (re-run with an SQL admin credential)"
    } elseif ($grantPlan.action -in @('infra', 'manual')) {
        $sqlGrantProblem = $grantPlan.message
        Write-Host "    $($grantPlan.message)" -ForegroundColor Red
        # id-pim-updater's user is made HERE only (the INFRA step leaves a user-assigned updater alone), so without the database job it
        # would never be made: the step fails and is run again once that job is there
        # (and the same on public SQL without an admin sign-in: nobody else makes it)
        if ($updDbMust) { $updOwnDbFailed = $true }
    } elseif (-not $storePlan.writes.Contains('PIM_SqlServer')) {
        $sqlGrantProblem = "$JobName has no PIM_SqlServer to grant against (see the store step above)."
        Write-Host "    $sqlGrantProblem" -ForegroundColor Red
    } elseif ($updMode.mode -ne 'existing') {
        # NEW-INSTALL-UPDATER-ID-1: the database user is id-pim-updater (never the job's name), in pim_updater + db_ddladmin, NOT db_owner
        # (Invardia 2026-12-15). What is there is kept; a user that cannot be confirmed FAILS this step at the end, named.
        try {
            $ownCid = if ($newUpd) { "$($newUpd.clientId)" } else { "$((Get-PimSignInIdentity -Resource $existingJob).clientId)" }
            if (-not $ownCid) { throw "the client id of $(Get-PimUpdaterIdentityName) could not be read" }
            . (Join-Path $here '_PimSetupShared.ps1')                  # Grant-PimMiSql / Invoke-PimSetupSqlAccessModel
            if (-not (Get-Command Get-PimSqlUpdaterLeastRoles -ErrorAction SilentlyContinue)) { . (Join-Path $solRootR 'engine\_shared\PIM-SqlAccess.ps1') }
            if ($grantPlan.action -eq 'direct') {
                if (-not $storePlan.writes.Contains('PIM_SqlDatabase')) { throw "$ManagerApp carries no PIM_SqlDatabase -- refusing to guess which database to create the user in." }
                . (Join-Path $solRootR 'engine\_shared\PIM-SqlStore.ps1')  # New-PimSqlConnection
                $ownAuth = @{ SqlServerFqdn = "$($storePlan.writes['PIM_SqlServer'])"; SqlDatabase = "$($storePlan.writes['PIM_SqlDatabase'])"; TenantId = $TenantId }
                if ($UseSignedInAccount) { $ownAuth['UseSignedInAccount'] = $true }
                else {
                    $ownAuth['SqlAdminClientId'] = $SqlAdminClientId
                    if ("$SqlAdminCertThumbprint".Trim()) { $ownAuth['SqlAdminCertThumbprint'] = $SqlAdminCertThumbprint } else { $ownAuth['SqlAdminClientSecret'] = $SqlAdminClientSecret }
                }
                $ownRead = {
                    $oc = Open-PimSetupAdminSqlConnection @ownAuth
                    try {
                        $ocm = $oc.CreateCommand(); $ocm.CommandTimeout = 60
                        $ocm.CommandText = Get-PimUpdaterLeastUserProofSql -DbUserName (Get-PimUpdaterIdentityName) -Sid (ConvertTo-PimSqlSidFromAppId -AppId $ownCid)
                        $ord = $ocm.ExecuteReader(); $orow = $null
                        try { if ($ord.Read()) { $orow = [pscustomobject]@{ userOk = $ord['userOk']; pimUpdater = $ord['pimUpdater']; ddlAdmin = $ord['ddlAdmin']; dbOwner = $ord['dbOwner'] } } } finally { $ord.Close() }
                        $orow
                    } finally { $oc.Close() }
                }
                $ownDb = Set-PimUpdaterOwnDatabaseUser -Route direct -ClientId $ownCid -Read $ownRead `
                             -Grant { param($n, $roles) Grant-PimMiSql -DbUserName $n -MiAppId $ownCid -Roles $roles @ownAuth } `
                             -Model { param($n) $om = Invoke-PimSetupSqlAccessModel @ownAuth -UpdaterUserName $n -UpdaterAppId $ownCid -UpdaterNoDbOwner; if ($om.skipped) { throw "the least-privilege model is not in this database, so $n would have no rights there: $($om.reason)" } }
            } else {
                $ownDbPath = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/jobs/$DbInitJobName"
                $ownDb = Set-PimUpdaterOwnDatabaseUser -Route dbinit -ClientId $ownCid -DbInitJobName $DbInitJobName `
                             -GetJobEnv { ConvertTo-PimJobEnvMap -Job (& $armInvoker -Method GET -Path $ownDbPath -ApiVersion $script:PimAcaApi) -ContainerName $DbInitJobName } `
                             -RunJob {
                                 param($w)
                                 # the update-state seed (step 4a) rides this same run instead of starting a second one
                                 if ($seedPlan.action -eq 'dbinit') { $w['PIM_DBINIT_UPDATE_SEED'] = ($seedInfo | ConvertTo-Json -Compress) }
                                 [void](Invoke-PimUpdateJobEnvWrites -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -JobName $DbInitJobName -Writes $w -ContainerName $DbInitJobName -ArmInvoker $armInvoker)
                                 & $dbJobFree
                                 $ox = Start-PimArmAcaJob -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $DbInitJobName
                                 if (-not $ox) { throw "could not start '$DbInitJobName'." }
                                 $ost = ''
                                 for ($oi = 0; $oi -lt 60; $oi++) {
                                     Start-Sleep -Seconds 10
                                     $ost = "$((Get-PimArmAcaJobExecution -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $DbInitJobName -Execution $ox).properties.status)".Trim()
                                     if ($ost -in @('Succeeded', 'Failed', 'Degraded')) { break }
                                 }
                                 $ost
                             }
                if ($seedPlan.action -eq 'dbinit') { $seedRode = $true }
            }
            Note $ownDb.reason
            $updOwnDbOk = $true
            if ($updDbMust) { [void](Invoke-PimUpdateJobEnvWrites -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -JobName $JobName -Writes ([ordered]@{ PIM_UPDATER_DB_USER = 'ok' }) -ContainerName $JobName -ArmInvoker $armInvoker) }
        } catch {
            $sqlGrantProblem = "$(("$($_.Exception.Message)" -split "`n")[0])"
            $updOwnDbFailed = $updDbMust
            Write-Host "    $sqlGrantProblem" -ForegroundColor Red
        }
    } else {
        Note $grantPlan.message
        try {
            $updOid = Get-PimUpdJobPrincipal -Name $JobName
            if (-not $updOid) { throw "$JobName has no system-assigned identity -- nothing to grant." }
            . (Join-Path $here '_PimSetupShared.ps1')                  # Resolve-PimMiAppId / Grant-PimMiSql
            $updAppId = Resolve-PimMiAppId -ObjectId $updOid -What $JobName
            if ($grantPlan.action -eq 'direct') {
                if (-not $storePlan.writes.Contains('PIM_SqlDatabase')) {
                    throw "$ManagerApp carries no PIM_SqlDatabase -- refusing to guess which database to create the user in."
                }
                $solRootG = Split-Path -Parent (Split-Path -Parent $here)
                if (-not (Get-Command Get-PimRestToken -ErrorAction SilentlyContinue)) { . (Join-Path $solRootG 'engine\_shared\PIM-Rest.ps1') }   # Get-PimRestToken
                . (Join-Path $solRootG 'engine\_shared\PIM-SqlStore.ps1')  # New-PimSqlConnection
                # PIM 100.156 B (framework 12.23 P4): the updater = a contained user with db_ddladmin + pim_updater (EXECUTE on
                # the signed access procedure) -- then the admin run of the model (same product code as the cut-over), so the
                # updater's role, its EXECUTE and the converge are in place before its first run.
                $updRoles = @(Get-PimSetupSqlUserRoles -DbUserName $JobName -Component 'updater')
                $sqlAuth = @{ SqlServerFqdn = "$($storePlan.writes['PIM_SqlServer'])"; SqlDatabase = "$($storePlan.writes['PIM_SqlDatabase'])"; TenantId = $TenantId }
                if ($UseSignedInAccount) { $sqlAuth['UseSignedInAccount'] = $true }
                else {
                    $sqlAuth['SqlAdminClientId'] = $SqlAdminClientId
                    if ("$SqlAdminCertThumbprint".Trim()) { $sqlAuth['SqlAdminCertThumbprint'] = $SqlAdminCertThumbprint } else { $sqlAuth['SqlAdminClientSecret'] = $SqlAdminClientSecret }
                }
                Grant-PimMiSql -DbUserName $JobName -MiAppId $updAppId -Roles $updRoles @sqlAuth
                Note "database user [$JobName] granted (MI appId $updAppId): $($updRoles -join ' + ')"
                $acc = Invoke-PimSetupSqlAccessModel @sqlAuth -UpdaterUserName $JobName -UpdaterAppId $updAppId
                if ($acc.skipped) { Warn "least-privilege model: $($acc.reason)" }
                else { Note "least-privilege model: signer $($acc.signer) (expires $($acc.signerExpiry)); $($acc.converge.statements) statement(s) converged; users $(@($acc.converge.users) -join ', ')" }
                # d4a324be: READ BACK the updater's own user -- its SID and db_owner on PIM's database -- as the SQL admin that
                # granted it. This read-back is the ONLY proof step 2c accepts before it takes the updater out of the group.
                try {
                    $pc = Open-PimSetupAdminSqlConnection @sqlAuth
                    $prow = $null
                    try {
                        $pcm = $pc.CreateCommand(); $pcm.CommandTimeout = 60
                        $pcm.CommandText = Get-PimUpdaterDbOwnerProofSql -DbUserName $JobName -Sid (ConvertTo-PimSqlSidFromAppId -AppId $updAppId)
                        $prd = $pcm.ExecuteReader()
                        try { if ($prd.Read()) { $prow = [pscustomobject]@{ userExists = $prd['userExists']; sidMatches = $prd['sidMatches']; dbOwner = $prd['dbOwner'] } } } finally { $prd.Close() }
                    } finally { $pc.Close() }
                    $updDbOwnerProof = Test-PimUpdaterDbOwnerProof -Row $prow -DbUserName $JobName
                } catch { $updDbOwnerProof = [pscustomobject]@{ ok = $false; reason = "the db_owner read-back of [$JobName] failed: $($_.Exception.Message)" } }
                if ($updDbOwnerProof.ok) { Note $updDbOwnerProof.reason } else { Warn $updDbOwnerProof.reason }
            } else {
                $dbPath = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/jobs/$DbInitJobName"
                $dbEnv  = ConvertTo-PimJobEnvMap -Job (& $armInvoker -Method GET -Path $dbPath -ApiVersion $script:PimAcaApi) -ContainerName $DbInitJobName
                $merged = Merge-PimDbInitPrincipals -Json $(if ($dbEnv.Contains('PIM_DBINIT_PRINCIPALS')) { "$($dbEnv['PIM_DBINIT_PRINCIPALS'])" } else { '' }) `
                              -Name $JobName -AppId $updAppId -Roles @(Get-PimSetupSqlUserRoles -DbUserName $JobName -Component 'updater')
                # PIM 100.156 B: the job's admin run of the least-privilege model names the updater, so its contained user
                # gets pim_updater + db_ddladmin + EXECUTE on the signed procedure in the same run.
                $accWant = ConvertTo-Json -Compress -InputObject ([ordered]@{ mode = 'setup'; updaterUserName = $JobName; updaterAppId = $updAppId })
                $accHave = $(if ($dbEnv.Contains('PIM_DBINIT_SQL_ACCESS')) { "$($dbEnv['PIM_DBINIT_SQL_ACCESS'])".Trim() } else { '' })
                # d4a324be: an updater that is still in the SQL admin group needs its db_owner user PROVEN in THIS run, so the
                # job runs again even when nothing changed (it reads every principal back and exits non-zero on a missing role).
                $needProof = [bool]($updExitCtx -and $updExitCtx.member -eq $true)
                if (-not $merged.changed -and $accHave -eq $accWant -and -not $needProof) {
                    Note "[$JobName] is already one of $DbInitJobName's principals -- created by its last run"
                } else {
                    # ARM, never az: the value is a JSON array, and cmd.exe strips its quotes (measured twice).
                    $dbWrites = [ordered]@{ PIM_DBINIT_PRINCIPALS = $merged.json; PIM_DBINIT_SQL_ACCESS = $accWant }
                    # 2026-10-08: the update-state seed (step 4a) rides this same run instead of starting a second one.
                    if ($seedPlan.action -eq 'dbinit') { $dbWrites['PIM_DBINIT_UPDATE_SEED'] = ($seedInfo | ConvertTo-Json -Compress); $seedRode = $true }
                    [void](Invoke-PimUpdateJobEnvWrites -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -JobName $DbInitJobName `
                               -Writes $dbWrites -ContainerName $DbInitJobName -ArmInvoker $armInvoker)
                    & $dbJobFree
                    $exec = Start-PimArmAcaJob -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $DbInitJobName
                    if (-not $exec) { throw "could not start '$DbInitJobName'." }
                    Note "execution $exec -- waiting"
                    $status = ''
                    for ($i = 0; $i -lt 60; $i++) {
                        Start-Sleep -Seconds 10
                        $status = "$((Get-PimArmAcaJobExecution -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $DbInitJobName -Execution $exec).properties.status)".Trim()
                        if ($status -in @('Succeeded', 'Failed', 'Degraded')) { break }
                    }
                    if ($status -ne 'Succeeded') { throw "the database bootstrap '$exec' ended '$status' (az containerapp job logs show -g $ResourceGroup -n $DbInitJobName --execution $exec --subscription $SubscriptionId)." }
                    Note "database user [$JobName] created in-cloud ($exec)"
                    # d4a324be: the job READ BACK every principal with its SID and EVERY wanted role and exits non-zero on a
                    # miss (dbinit-job-entry.ps1), so 'Succeeded' with db_owner among the roles IS the read-back proof.
                    $dbRolesX = @(Get-PimSetupSqlUserRoles -DbUserName $JobName -Component 'updater')
                    $updDbOwnerProof = if ($dbRolesX -contains 'db_owner') {
                        [pscustomobject]@{ ok = $true; reason = "database user [$JobName] read back by $DbInitJobName execution $exec with $($dbRolesX -join ' + ') (db_owner on PIM's database)" }
                    } else { [pscustomobject]@{ ok = $false; reason = "the updater's roles ($($dbRolesX -join ' + ')) do not include db_owner -- not proven" } }
                }
            }
        } catch {
            $sqlGrantProblem = "the database user for $JobName was NOT granted: $($_.Exception.Message)"
            Write-Host "    $sqlGrantProblem" -ForegroundColor Red
        }
    }
}

# ---- 2c. d4a324be MIGRATION, part 2 -- THE UPDATER LEAVES THE SQL ADMIN GROUP (owner 2026-12-01) -------------------------
# Only AFTER its own db_owner user was granted AND read back in this run ($updDbOwnerProof, step 2b). The removal is made
# by THIS deploy's identity (the person or the Support-app session running it): the group is role-assignable, and the
# updater itself holds no right to change its members. Not proven / not readable / refused = the membership STAYS and
# this says so -- an updater without database rights cannot apply the schema, which would break every later update.
if ($updExitCtx -and $updExitCtx.member -eq $true) {
    Step "SQL admin group '$SqlAdminGroupName' -- the updater's membership from an earlier version"
    $proofNow = $updDbOwnerProof
    $updExit = Invoke-PimUpdaterAdminGroupExit -Graph $updExitCtx.inv.Graph -Arm $updExitCtx.inv.Arm -SubscriptionId $SubscriptionId `
              -SqlResourceGroup $updExitCtx.srv.resourceGroup -SqlServerName $updExitCtx.srv.name -UpdaterObjectId $updExitCtx.oid `
              -GroupName $SqlAdminGroupName -ProveDbOwner { $proofNow }.GetNewClosure()
    if ($updExit.removed) { Note $updExit.reason }
    elseif ($updExit.ok) { Note $updExit.reason }
    else {
        Warn "the updater STAYS in '$SqlAdminGroupName': $($updExit.reason)"
        $updExitKept = "the updater is still a member of the SQL admin group '$SqlAdminGroupName' (d4a324be not finished; it keeps updating as before): $($updExit.reason)"
    }
}

# ---- 3. read the job back ----------------------------------------------------------------------
if (-not $WhatIfPreference) {
    $backJob = Get-PimArmAcaJob -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $JobName -ErrorAsNull
    $back = if ($backJob) { ([ordered]@{ name = "$($backJob.name)"; trigger = "$($backJob.properties.configuration.triggerType)"; cron = "$($backJob.properties.configuration.scheduleTriggerConfig.cronExpression)"; image = "$(@($backJob.properties.template.containers)[0].image)" } | ConvertTo-Json -Compress) } else { '' }
    if (-not $back) { throw "Deploy-PimUpdateJob: '$JobName' cannot be read back after deployment -- do not treat this as installed." }
    Note "verified: $back"
    if ($newUpd) {
        $ownBack = Test-PimUpdaterJobOwnIdentity -Job $backJob -SignIn (Get-PimSignInIdentity -Resource $backJob)
        if (-not $ownBack.ok) { throw "Deploy-PimUpdateJob: '$JobName' was created, but $($ownBack.reason) -- do not treat this as installed." }
        Note "verified: $($ownBack.reason)"
    }

    # BUG-162 -- THE RING THE JOB ACTUALLY CARRIES, READ OFF THE DEPLOYED JOB.
    # A silently different ring is a silently different VERSION: dp998 was built at 2.4.366 with
    # `"updater": { "ring": 1 }` in its config and came up carrying PIM_UPDATE_RING=2, whose channel
    # held 2.4.324 -- and its first nightly run rolled the whole environment 42 versions backward.
    # The env writes above are already read back value-by-value, so this cannot fail for a value this
    # script wrote; it catches the case the writes cannot see -- something else (a later YAML apply, a
    # concurrent deploy, a hand edit) leaving a ring that is not the one this run decided. Cheap, and
    # the alternative is finding out at 03:00.
    $ringBack = ''
    try {
        $jobBack  = & $armInvoker -Method GET -Path $jobArmPath -ApiVersion $script:PimAcaApi
        $envBack  = ConvertTo-PimJobEnvMap -Job $jobBack -ContainerName $JobName
        if (-not $envBack.Count) { $envBack = ConvertTo-PimJobEnvMap -Job $jobBack }
        if ($envBack.Contains('PIM_UPDATE_RING')) { $ringBack = "$($envBack['PIM_UPDATE_RING'])".Trim() }
    } catch { Warn ("could not read the ring back over ARM: " + (Hide-PimSasText "$($_.Exception.Message)")) }
    if (-not $ringBack) {
        throw ("Deploy-PimUpdateJob: '$JobName' carries NO PIM_UPDATE_RING after this deploy. An updater with " +
               'no ring is an updater nothing controls -- do not treat this as installed.')
    }
    if ($ringBack -ne "$($ringPlan.ring)") {
        throw ("Deploy-PimUpdateJob: the DEPLOYED ring is not the ring this deploy decided -- '$JobName' carries " +
               "PIM_UPDATE_RING=$ringBack, expected $($ringPlan.ring). A different ring approves a different " +
               'VERSION, so this environment would move somewhere nobody asked for (a ring-2 job on an ' +
               'environment built for ring 1 rolled it 42 versions BACKWARD overnight). Re-run this script with ' +
               "-UpdateRing $($ringPlan.ring) and check nothing else is writing this job.")
    }
    Note "ring verified on the deployed job: PIM_UPDATE_RING=$ringBack"

    # ENGINE-NO-UPDATER-RIGHTS-1 / UPDATER-HEAL-1: the engine puts this job back on its last good image until the shared image job does. For that
    # it has Contributor on this ONE job: added when it is not there, never removed here (Grant-PimEngineUpdaterJobAccess, _PimSetupShared.ps1).
    if (-not $SkipRoleAssignment) {
        try {
            . (Join-Path $here '_PimSetupShared.ps1')
            $engJob = Get-PimArmAcaJob -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $TickJobName
            $engOid = if ($engJob) { "$(Get-PimSignInPrincipalId -Resource $engJob)".Trim() } else { '' }
            if ($engOid) {
                Step "$TickJobName can repair $JobName (Contributor on this one job, until the image job repairs it)"
                $eu = Grant-PimEngineUpdaterJobAccess -EngineObjectId $engOid -UpdaterJobId "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/jobs/$JobName" -SubscriptionId $SubscriptionId -Name $TickJobName
                if ($eu.ok) { Note "$($eu.reason)" } else { Warn "$($eu.reason)" }
            } elseif ($engJob) { Warn "whether $TickJobName can repair $JobName was not checked: the identity it signs in as could not be read" }
        } catch { Warn "whether $TickJobName can repair $JobName was not checked ($((("$($_.Exception.Message)") -split "`n")[0]))" }
    }
}

# ---- 4. what does this ring APPROVE, read the way the job itself will read it -----------------
# A deploy that reports "installed" while its ring approves nothing -- or approves a version this
# environment is not on -- is a success message about an environment that will not do what the
# operator thinks. Say it here, loudly, while someone is watching.
$curVer = if ("$LastBuiltVersion".Trim()) { "$LastBuiltVersion".Trim() }
          elseif ("$TargetVersion".Trim()) { "$TargetVersion".Trim() }
          elseif ($ringPlan.writes.Contains('PIM_UPDATE_LAST_BUILT')) { "$($ringPlan.writes['PIM_UPDATE_LAST_BUILT'])" }
          elseif ("$TargetImage" -notmatch '@' -and "$TargetImage" -match ':(?<t>[^:/]+)$') { $Matches['t'] } else { '' }   # never a digest's hex

# ---- 4a. 2026-10-08 -- RECORD THE RING IN THE ENVIRONMENT'S OWN STORE ---------------------------------------
# 🔴 Owner, on a freshly installed production environment whose header said "Update ring: not recorded": "the page
# does not show the update ring. you need to apply that as part of the deployment. it seems to pull data from wrong
# place". The Manager reads pim.Settings['UpdateState'], which only the update job wrote -- after its first run, at
# its next 03:00. This deploy has just written PIM_UPDATE_RING onto the job and read it back (step 3), so it records
# that fact now: a record of kind 'deploy' ("installed -- no update run yet"). Over a REAL run record it only sets
# the configured* fields (Invoke-PimUpdateStateDeploySeed), and a read failure writes nothing.
# Best-effort by design: a reporting record never fails a deploy -- it says what happened, in yellow if it did not.
Step "record the update ring in the store ($($seedPlan.action))"
switch ($seedPlan.action) {
    'host' {
        try {
            $solRootS = Split-Path -Parent (Split-Path -Parent $here)
            . (Join-Path $here '_PimSetupSql.ps1')                          # Connect-PimSetupStore (+ PIM-Rest / PIM-SqlStore)
            . (Join-Path $solRootS 'engine\_shared\PIM-UpdateState.ps1')    # Invoke-PimUpdateStateDeploySeed
            $seedDb = if ($storePlan.writes.Contains('PIM_SqlDatabase')) { "$($storePlan.writes['PIM_SqlDatabase'])" } else { 'PimPlatform' }
            $seedCs = if ($UseSignedInAccount) {
                          Connect-PimSetupStore -SqlServerFqdn "$($storePlan.writes['PIM_SqlServer'])" -SqlDatabase $seedDb -TenantId $TenantId -UseSignedInAccount
                      } else {
                          Connect-PimSetupStore -SqlServerFqdn "$($storePlan.writes['PIM_SqlServer'])" -SqlDatabase $seedDb -TenantId $TenantId `
                              -ClientId $SqlAdminClientId -CertThumbprint $SqlAdminCertThumbprint
                      }
            $sr = Invoke-PimUpdateStateDeploySeed -ConnectionString $seedCs -Environment $seedInfo.environment -Ring $seedInfo.ring `
                      -Source $seedInfo.source -InstalledVersion $seedInfo.installedVersion -Hold $seedInfo.hold -ConfiguredUtc $seedInfo.configuredUtc
            if ($sr.ok) { Note "update state: $($sr.reason) -- the Manager header shows $(Get-PimUpdateRingLabel -Ring $seedInfo.ring) now" }
            else { Warn "update state NOT recorded ($($sr.reason)). The Manager shows 'not recorded' until '$JobName' first runs." }
            # the release this install runs: only when the Manager's own tag (the setup wrote it with the image) says the same version
            $rr = Invoke-PimRunningReleaseDeployRecord -ConnectionString $seedCs -InstalledVersion $seedInfo.installedVersion `
                      -DeployedVersion (Get-PimIuTagValue -Tags $mgrObj.tags -Name (Get-PimIuTagNames).code)
            if ($rr.ok) { Note "running release: $($rr.reason)" } else { Warn "running release NOT recorded: $($rr.reason)" }
        } catch {
            Warn "update state NOT recorded: $($_.Exception.Message). The Manager shows 'not recorded' until '$JobName' first runs."
        }
    }
    'dbinit' {
        if ($seedRode) { Note "the ring was handed to '$DbInitJobName' with its database-user run above (see that execution's log)" }
        else {
            try {
                [void](Invoke-PimUpdateJobEnvWrites -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -JobName $DbInitJobName `
                           -Writes ([ordered]@{ PIM_DBINIT_UPDATE_SEED = ($seedInfo | ConvertTo-Json -Compress) }) -ContainerName $DbInitJobName -ArmInvoker $armInvoker)
                & $dbJobFree
                $sx = Start-PimArmAcaJob -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $DbInitJobName
                if (-not $sx) { throw "could not start '$DbInitJobName'." }
                Note "execution $sx -- waiting"
                $sst = ''
                for ($i = 0; $i -lt 60; $i++) {
                    Start-Sleep -Seconds 10
                    $sst = "$((Get-PimArmAcaJobExecution -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $DbInitJobName -Execution $sx).properties.status)".Trim()
                    if ($sst -in @('Succeeded', 'Failed', 'Degraded')) { break }
                }
                if ($sst -eq 'Succeeded') { Note "update state recorded from inside the environment ($sx) -- an older '$DbInitJobName' image ignores it, and then '$JobName' records it on its first run" }
                else { Warn "'$DbInitJobName' execution $sx ended '$sst' -- the ring may not be recorded until '$JobName' first runs." }
            } catch {
                Warn "update state NOT recorded in-cloud: $(Hide-PimSasText "$($_.Exception.Message)"). The Manager shows 'not recorded' until '$JobName' first runs."
            }
        }
    }
    default { Note $seedPlan.message }
}
# The updater's 15-minute check can start before the record above is there: it then takes the Manager's code version tag off (not
# proven yet). Put back when the Manager still runs the image that tag was written with -- the record proves it at the next check.
$mgrCode = Get-PimIuTagValue -Tags $mgrObj.tags -Name (Get-PimIuTagNames).code
if ($mgrCode -and $seedPlan.action -in @('host', 'dbinit') -and $mgrCode -ceq (ConvertTo-PimIuCodeVersion -Value $seedVersion)) {
    $mgrNow = Get-PimArmAcaApp -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $ManagerApp -ErrorAsNull
    $mgrImgs = @(@($mgrObj, $mgrNow) | ForEach-Object { "$((Get-PimAcaManagerContainer -App $_ -ContainerName $ManagerApp).image)".Trim() })
    if ($mgrNow -and $mgrImgs[0] -and $mgrImgs[0] -ceq $mgrImgs[1] -and -not (Get-PimIuTagValue -Tags $mgrNow.tags -Name (Get-PimIuTagNames).code)) {
        foreach ($l in @((Invoke-PimIuRollTags -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Resources @(@{ kind = 'app'; name = $ManagerApp }) -CodeVersion $mgrCode).lines)) { Note $l }
    }
}

# INSTALL-FIX (100.25 item 2) + UPDATE-SIGNED-ONLY-1: no ring channel file is ever read (the unsigned reader is removed);
# the source decides, as the seed above records it -- Invardia = ok, anything else = the removed unsigned path (error).
$chRep = Get-PimUpdateSourceReport -Source (Get-PimUpdateStateSeedSource -UpdateSource "$UpdateSource" -ExistingEnv $existingEnv -SourceUrl "$($ringPlan.sourceUrl)") `
             -SourceUrlTemplate $ringPlan.sourceUrl -Ring $ringPlan.ring -CurrentVersion $curVer
switch ($chRep.level) {
    'ok'    { Write-Host "==> $($chRep.line)" -ForegroundColor Green }
    'warn'  { Write-Host "==> $($chRep.line)" -ForegroundColor Yellow }
    default { Write-Host "==> $($chRep.line)" -ForegroundColor Red }
}

if ($sqlGrantProblem -or $storePlan.level -eq 'error') {
    Write-Host '==> STORE: this updater cannot verify schema yet, so it REFUSES every release that moves the version.' -ForegroundColor Red
    if ($sqlGrantProblem) { Write-Host "    $sqlGrantProblem" -ForegroundColor Red }
}
# d4a324be: a membership kept on purpose (db_owner not proven, or the removal refused) is REPORTED, never a failed deploy --
# the updater keeps working through the group until a later run (or a Privileged Role Administrator) finishes the move.
if ($updExitKept) { Write-Host "==> SQL ADMIN GROUP: $updExitKept" -ForegroundColor Yellow }
# BUG-173's "backward ring" failure read the unsigned ring channel (channel.json); UPDATE-SIGNED-ONLY-1 removed that reader
# (2026-12-12). A ring's version now comes only from Invardia's signed manifest, and the updater itself refuses to move
# backward (Get-PimUpdateDowngradeDecision) -- so there is no host-side channel to compare against here.
# A source report at level error is the removed unsigned path: the job is deployed, but it will never update -- a FAILED deploy.
if ($chRep.level -eq 'error') {
    Write-Host "==> FAILED: '$JobName' is deployed, but its update source is not a signed release -- it will NOT update." -ForegroundColor Red
    Write-Host "    $($chRep.message)" -ForegroundColor Red
    exit 1
}
if ($updOwnDbFailed -or ($updDbMust -and -not $updOwnDbOk -and -not $WhatIfPreference -and $storePlan.level -eq 'error')) {
    if (-not $sqlGrantProblem) { $sqlGrantProblem = 'the store PIM Manager uses could not be read, so no database user was made' }
    Write-Host "==> FAILED: '$JobName' is there, but its database access is not complete ($sqlGrantProblem). Run the same command again (an installation: with -Resume)." -ForegroundColor Red
    exit 1
}
Write-Host "==> Nightly updater installed on ring $($ringPlan.ring). It runs $Cron (UTC)$(if ($jobCron -ne "$Cron") { " and checks for an update-now signal on '$jobCron'" })." -ForegroundColor Green
Write-Host "    Trigger it now with:" -ForegroundColor DarkGray
Write-Host "      az containerapp job start -g $ResourceGroup -n $JobName --subscription $SubscriptionId" -ForegroundColor White
Write-Host "    Watch it with:" -ForegroundColor DarkGray
Write-Host "      az containerapp job execution list -g $ResourceGroup -n $JobName --subscription $SubscriptionId -o table" -ForegroundColor White
exit 0
