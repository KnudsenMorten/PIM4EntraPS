<#
.SYNOPSIS
    §53 -- the in-container entry point of the nightly PIM update job (`ca-pim-update`).

.DESCRIPTION
    Runs INSIDE the pim-manager image, on the Container Apps Job's cron cadence, and rolls the
    environment to a ring-approved image over ARM REST. No `az` CLI, no PowerShell modules -- the
    image has neither, and adding the Azure CLI to every customer's container to roll a container
    is a dependency this codebase has deliberately avoided everywhere else.

    🔑 IT ROLLS, IT DOES NOT BUILD. The target image is BUILT ELSEWHERE and named here. That is
    the whole safety property: this job needs no ACR push rights, no source tree and no git, so
    the worst it can do is move an environment between two images that already exist. Which image
    it is allowed to move to is the operator's decision (the ring), not this job's.

    ORDER MATTERS, and it is the reverse of what feels natural:
      1. the Manager app   -- the thing users see
      2. the tick job      -- so the engine matches the Manager
      3. ITSELF, last      -- a job that stamps its own image takes effect on the NEXT run, so
                              doing it first would leave the current run rolling everything else
                              with a definition it had already replaced.

    🪤 A ROLL WITHOUT A HEALTH CHECK IS NOT AN UPDATE, IT IS A CHANGE. The Manager roll is gated
    on the app reaching a healthy running revision, and rolls back on its own if it does not.

.NOTES
    Every input arrives as an environment variable, because that is what a Container Apps Job can
    be given. Nothing is read from a command line.
#>
[CmdletBinding()] param()
#Requires -Version 7.0
$ErrorActionPreference = 'Stop'

# 🔴 TWO LEVELS UP, NOT ONE. This file lives in <solution>\tools\pim-engine\, so the solution root
# is '..\..' -- exactly what both sibling job entries already do (Invoke-PimEngineCore line 66,
# downlink-job-entry line 78). One Split-Path lands on <solution>\tools, and the first thing the
# job did in its first live execution was:
#     The term '/app/PIM4EntraPS/tools/engine/_shared/PIM-Rest.ps1' is not recognized ...
# 🪤 There is no offline test that can catch this by reading the file -- the path is only wrong
# once something resolves it -- so the guard below turns "wrong path" into a message that names
# what it looked for, instead of a dot-source failure that reads like a missing cmdlet.
$here    = Split-Path -Parent $PSCommandPath
$solRoot = Split-Path -Parent (Split-Path -Parent $here)
$shared  = Join-Path $solRoot 'engine\_shared'
if (-not (Test-Path -LiteralPath (Join-Path $shared 'PIM-Rest.ps1'))) {
    throw ("update-job-entry: the engine shared folder was not found at '$shared' " +
           "(resolved from '$PSCommandPath'). The image layout is not what this job expects.")
}
. (Join-Path $solRoot 'engine\_shared\PIM-Rest.ps1')
# 🔒 IDENTITY-TIERS-1 / SUPPORT-APP-1: the updater is a runtime path -- its managed identity, never a client secret.
Assert-PimRuntimeIdentity -Role updater
. (Join-Path $solRoot 'engine\_shared\PIM-InstallNames.ps1')   # CR5 step 1 (PIM 100.149): every resource name from one resolver
# QUIESCE-DIED-1 (1): a process liveness line every 5 min, whatever this run is blocked on (never fails the update)
. (Join-Path $solRoot 'engine\_shared\PIM-Beat.ps1')
$pimBeat = Start-PimBeat; if ($pimBeat.started -or $pimBeat.reason -match 'could not') { Write-Host "[beat] $($pimBeat.reason)" }
. (Join-Path $solRoot 'engine\_shared\PIM-DisplayNameRename.ps1')   # CR5 item 5: the display names people read (switch, OFF)
. (Join-Path $solRoot 'engine\_shared\PIM-ArmContainerApps.ps1')
. (Join-Path $solRoot 'engine\_shared\PIM-SyncAutomateIT.ps1')   # the decision core (semver + pin gate)
. (Join-Path $solRoot 'engine\_shared\PIM-AcrBuild.ps1')         # §55 build in the registry, over ARM
. (Join-Path $solRoot 'engine\_shared\PIM-UpdateSource.ps1')     # §55 where this ring's source comes from
# 🔴 BUG-231 -- LOAD-BEARING, AND ITS ABSENCE IS SILENT. The desired-state gate below calls
# Get-PimPolicyBaselineFromArchive / Compare-PimPolicyBaseline behind a `Get-Command ... -ErrorAction
# SilentlyContinue` guard. Without this line that guard is FALSE FOREVER: the gate reports
# "SKIPPED -- the target version's policy templates could not be read" on every run and waves every
# roll through, looking correct while protecting nothing. Caught by Test-PimCodeAudit's
# INERT-CAPABILITY class, which exists because this exact shape shipped before.
. (Join-Path $solRoot 'engine\_shared\PIM-PolicyBaseline.ps1')   # BUG-231 the desired-state gate's fingerprint + verdict
# §56.4 -- the SCHEMA phase. Loaded HERE with the rest, not lazily next to the step that uses it:
# a shared file this entry point never dot-sources makes every `Get-Command` guard around it false
# forever, which is the audit's INERT-CAPABILITY class and reports "skipped" as though it were fine.
. (Join-Path $solRoot 'engine\_shared\PIM-ChangeQueue.ps1')      # Initialize-PimSqlStore CALLS Get-PimChangeQueueDdl
. (Join-Path $solRoot 'engine\_shared\PIM-SqlStore.ps1')         # connection + query/DDL, over the container's MI
. (Join-Path $solRoot 'engine\_shared\PIM-UpdateTelemetry.ps1')  # §56.6 one record per run, write-only
. (Join-Path $solRoot 'engine\_shared\PIM-UpdateState.ps1')      # §71.43 the SAME run, recorded IN the environment
. (Join-Path $solRoot 'engine\_shared\PIM-FailureCatalog.ps1')   # 100.31 the OOM code the sizing self-correct reads
. (Join-Path $solRoot 'engine\_shared\PIM-TenantSizing.ps1')     # 100.31 the tick's size for this tenant + the SQL tier / max size (100.37)
. (Join-Path $solRoot 'engine\_shared\PIM-JobSelfId.ps1')        # 100.166 (a) pull / publish learn their own id + Reader on themselves
. (Join-Path $solRoot 'engine\_shared\PIM-KeyVaultPrivate.ps1')  # rule 11: a private install's Key Vault is private (step 2g-bis)
. (Join-Path $solRoot 'engine\_shared\PIM-ReturnRoute.ps1')      # rule 11d: a private install's return route -- REPORTED only (step 2g-ter)
. (Join-Path $solRoot 'engine\_shared\PIM-TlsInspection.ps1')    # PRIVATE-NO-TLS-INSPECT-1: a failed run that met TLS inspection names it (Send-PimUpdateOutcome)
. (Join-Path $solRoot 'engine\_shared\PIM-ConvergeDefaults.ps1') # 100.40 / framework 12.16 the install defaults an EXISTING install converges to
. (Join-Path $solRoot 'engine\_shared\PIM-UpdaterPermissionCheck.ps1') # 95.2i the engine's rights vs. what this version needs (report only, never a grant)
. (Join-Path $solRoot 'engine\_shared\PIM-EngineAzureAccess.ps1') # 95.2k the engine's Azure rights vs the DEFINED scopes -- REPORT only here
. (Join-Path $solRoot 'engine\_shared\PIM-SqlAccess.ps1')        # framework 12.23 / PIM 100.156 least-privilege roles via the signed procedure
. (Join-Path $solRoot 'engine\_shared\PIM-SqlAccessCutover.ps1')  # framework 12.23 P8 exception: a private-SQL install starts its own in-network cut-over
. (Join-Path $solRoot 'engine\_shared\PIM-AsBuilt.ps1')          # 100.61 the as-built job + store + view an EXISTING install converges to
. (Join-Path $solRoot 'engine\_shared\PIM-BuiltinAuth.ps1')     # BUILT-IN-AUTH-1 the built-in sign-in standard: REPORTED (2f-quater) + AUTH-CONVERGE-1 / FRONT-LEFTOVER-CLEAN-1 (2f-auth, 2f-front)
# AI-CHAT-CONVERGE-1 (3.1.27): the AI chat is Pro (engine/ai-chat is not in the Community release) -- loaded where it is there
. (Join-Path $solRoot 'engine\_shared\PIM-SqlVaBaseline.ps1')    # SQL-VA-BASELINE-1: Defender's baseline of PIM's own members, exact match only
$aiChatLib = Join-Path $solRoot 'engine\ai-chat\PIM-AiChat.ps1'
if (Test-Path -LiteralPath $aiChatLib) { . $aiChatLib }
. (Join-Path $solRoot 'engine\_shared\PIM-SecUpdate.ps1')        # SEC-PATCH-PIPELINE-1 pt 8 (2026-11-27): caj-pim-secupdate is never created; step 2e-secupdate removes one that exists
. (Join-Path $solRoot 'engine\_shared\PIM-Wake.ps1')             # WAKE-1 (3.1.26) the wake queue + the event-triggered wake job (step 2e-sexies; grants REPORTED only)
. (Join-Path $solRoot 'engine\_shared\PIM-SupportQuery.ps1')     # PRIVATE-SUPPORT-READ-1 v4: the support read queue + identity + job, the oid registration (step 2e-septies; grants REPORTED only)
. (Join-Path $solRoot 'engine\_shared\PIM-DbInitJob.ps1')        # OPEN-06 the in-network database job on every install (created, NEVER started)
. (Join-Path $solRoot 'engine\_shared\PIM-DbInitMembership.ps1') # framework 4.5 point 5: the database job identity in the SQL admin group, (a)-(d) + renewal
. (Join-Path $solRoot 'engine\_shared\PIM-DownlinkSqlUser.ps1')  # G3A-COPY-LEFTOVER: the pull job's OWN database user (100.156 B); its admin group membership READ only
. (Join-Path $solRoot 'engine\_shared\PIM-UpdaterGraphRoles.ps1') # owner 2026-11-05: the updater's Graph permissions, ONE list; checked (never self-granted)
. (Join-Path $solRoot 'engine\_shared\PIM-AppRegOwner.ps1')      # APP-REG-OWNER (SECAUDIT-1a item 2): the updater owns PIM's app registrations -- READ + one proof PATCH (step 2f-bis)
. (Join-Path $solRoot 'engine\_shared\PIM-SqlAudit.ps1')         # SECPACK-SQL-AUDIT the SQL server's audit -> the install's workspace
. (Join-Path $solRoot 'engine\_shared\PIM-UpdateNow.ps1')        # framework 8.18 UPDATE-NOW: the 15-minute signal check + the run kind + own cron
. (Join-Path $solRoot 'engine\_shared\PIM-SetupSteps.ps1')        # FLEET-SETUPSTEPS the one-time install steps' facts (read only) for the heartbeat
. (Join-Path $solRoot 'engine\_shared\PIM-IdentitySplit.ps1')     # NAM-03 the identity standard id-pim-<role>: the setup fact identityNames (read only, step 2g)
. (Join-Path $solRoot 'engine\_shared\PIM-GuardLimits.ps1')      # guard limits (owner 2026-11-09: Strict mode never blocks an update)
. (Join-Path $solRoot 'engine\_shared\PIM-EngineStopped.ps1')    # ENGINE-STOPPED-NOTICE-1: is the engine standing still? (every 15-minute check)
. (Join-Path $solRoot 'engine\_shared\PIM-SchemaQuiesce.ps1')    # SCHEMA-QUIESCE-818 (framework 8.18): no database change under a running PIM job
. (Join-Path $solRoot 'engine\_shared\PIM-SecretsToKeyVault.ps1') # the secrets into the install's own Key Vault (step 2f-ter; writes secrets, never a role)
. (Join-Path $solRoot 'engine\_shared\PIM-SecretHandover.ps1')   # SECRETS-WRITE the sealed hand-over a person leaves for the updater (step 2f-ter-bis; writes secrets, never a role)
. (Join-Path $solRoot 'engine\_shared\PIM-UpdateTrack.ps1')      # OPEN-13 / framework 8.8 UPDATE-TRACK: the run's stages to Invardia (best effort)
. (Join-Path $solRoot 'engine\_shared\PIM-RunningImages.ps1')    # SEC-LANE-1: the images the install runs NOW (digest + .NET) -> heartbeat Update.runningImages
. (Join-Path $solRoot 'engine\_shared\PIM-RevisionMode.ps1')     # SEC-PATCH-PIPELINE-1 pt 6: nothing old answers after a swap (the LAST step, Save-PimUpdaterRevisions)
. (Join-Path $solRoot 'engine\_shared\PIM-WebAppSizing.ps1')     # WEBAPP-ONDEMAND-1 pt 4: the Manager's on-demand state -> pim.Settings WebAppSizingFact (reporting only)
. (Join-Path $solRoot 'engine\_shared\PIM-CustomerTrust.ps1')    # CUSTOMER-TRUST-LAYER-1: the customer CA layer's fact -> pim.Settings CustomerTrustState (reporting only, step 2-ct)
. (Join-Path $solRoot 'engine\_shared\PIM-WebAppAlwaysOn.ps1')   # WEBAPP-ONDEMAND-1 pts 2+5 / WEBAPP-ALWAYSON-APPLY-1: the updater applies 24x7 / on demand (step 2-ao)
. (Join-Path $solRoot 'engine\_shared\PIM-PolicyTemplateStore.ps1') # WEBAPP-ONDEMAND-1 (F): the policy-template upgrade, moved out of the Manager's start (step 2-ms)
. (Join-Path $solRoot 'engine\_shared\PIM-ManagerStartSteps.ps1') # WEBAPP-ONDEMAND-1 (E)(F)(I): the Manager's three start steps, run + read back by the updater (step 2-ms)
. (Join-Path $solRoot 'engine\_shared\PIM-UpdaterSupportSweep.ps1') # SECAUDIT-1a 4c: the updater is an independent sweeper, every run (step 2-sj); a small copy of the signed revoke call -- PIM-SupportJit's install SQL never enters the update path
. (Join-Path $solRoot 'engine\_shared\PIM-RegistryPrune.ps1')    # IMAGE-PRUNE (framework IMAGE-PATCH-1): the own registry keeps current + previous (step 3b)
. (Join-Path $solRoot 'engine\_shared\PIM-LiveRights.ps1')       # RIGHTS-1.8: what each identity really holds against that list (read only)
. (Join-Path $solRoot 'engine\_shared\PIM-RightsList.ps1')       # WEB-TRIM-1: the approved rights list (the web identity's approved set, step 2h)
. (Join-Path $solRoot 'engine\_shared\PIM-JobLanes.ps1')         # WEB-TRIM-1: Register-PimTrustStaleReport -- ONE fix request per reported item (step 2h)
. (Join-Path $solRoot 'engine\_shared\PIM-WebIdentityTrim.ps1')  # WEB-TRIM-1: id-pim-web trimmed to its approved set, removals only (step 2h)
. (Join-Path $solRoot 'engine\_shared\PIM-EnvSuperAdminBind.ps1')   # ENV-SUPERADMIN-BIND-1: PIM_SuperAdmins bound to object ids (step 2d-esb) -- DATA-PIM-001: a migration helper only
. (Join-Path $solRoot 'engine\_shared\PIM-AccessGrant.ps1')       # DATA-PIM-001: Manager access copied into pim.AccessGrant (step 0-ag, BEFORE the Manager roll; re-synced every run)
. (Join-Path $solRoot 'engine\_shared\PIM-DeptOwnerBind.ps1')     # review round 1: department owners bound to their object id (the backfill, step 2d-dob)
. (Join-Path $solRoot 'engine\_shared\PIM-FirstAdminSeed.ps1')    # FIRST-SUPERADMIN-1 (A): the job identity's grant on the used first-SuperAdmin secret removed (step 2h-ter)
. (Join-Path $solRoot 'engine\_shared\PIM-SupportLegacyOwner.ps1') # SECAUDIT-1a 4a: the Support app's legacy standing db_owner -- the database job removes it after both proofs (step 2h-bis)
. (Join-Path $solRoot 'engine\_shared\PIM-ManagerApiApps.ps1')   # SUPPORT-FIX-API-1 (framework 12.30 / 12.31): enrol the tagged support app (role Support) + READ the API app hardening (step 2d-api)
. (Join-Path $solRoot 'engine\_shared\PIM-EngineAudience.ps1')   # 3.1.97: the engine jobs' own sign-in audience (before the engine rolls, and on every converge)
. (Join-Path $solRoot 'engine\_shared\PIM-SharedImageJob.ps1')   # SHARED-IMAGE-JOB-ADOPT-1: Invardia's shared image-update job caj-pim-image-patch (steps 2-iu, 2e-iu)
. (Join-Path $solRoot 'engine\_shared\PIM-RunMemory.ps1')        # RUN-MEMORY-1: what this run uses, one line at fixed points (reads only)

function Say($m, $c = 'Gray') { Write-Host ("[update] " + $m) -ForegroundColor $c }
# ---- UPDATE-GOES-ON-1 + RUN-MEMORY-1 -- WHERE THIS RUN IS, AND WHAT IT USES ------------------------------------------------------------
# A run that moves a version writes down that it is busy (pim.Settings UpdateRunOpen; PIM-UpdateNow.ps1 has the rules) and how far it is.
# The note is cleared when the run records its outcome, so one that is left behind is of a run that was stopped from outside.
$script:PimOpenRun = $null              # that note while it is this run's own
$script:PimOpenRunOwn = $false
$script:PimRunMemoryHighest = $null     # the highest reading of this run
function Read-PimUpdaterOpenRun {
    try { $roCs = "$(Get-PimUpdaterStoreCsHealed)"; if (-not $roCs.Trim()) { throw 'no store' }; return (ConvertFrom-PimUpdateOpenRun -Stored (Get-PimSqlSettingRaw -ConnectionString $roCs -Name (Get-PimUpdateOpenRunSetting))) }
    catch { $roN = ConvertFrom-PimUpdateOpenRun -Stored ''; $roN.read = $false; return $roN }
}
function Read-PimUpdaterOpenRunOutcome {
    # how the last run ended, as Send-PimUpdateOutcome recorded it; a read that fails is not the same as none
    try { $rcCs = "$(Get-PimUpdaterStoreCsHealed)"; if (-not $rcCs.Trim()) { throw 'no store' }; return (ConvertFrom-PimUpdateOpenRunOutcome -Stored (Get-PimSqlSettingRaw -ConnectionString $rcCs -Name (Get-PimUpdateStateSettingName))) }
    catch { $rcN = ConvertFrom-PimUpdateOpenRunOutcome -Stored ''; $rcN.read = $false; return $rcN }
}
function Save-PimUpdaterOpenRun {
    <# $true = written. Never throws. #>
    param([Parameter(Mandatory)][hashtable]$Record, [switch]$Ended)
    try { Set-PimSqlSetting -ConnectionString "$(Get-PimUpdaterStoreCsHealed)" -Name (Get-PimUpdateOpenRunSetting) -ValueJson (ConvertTo-PimUpdateOpenRunJson -Record $Record -Ended:$Ended); return $true }
    catch { Say "  how far this run is could not be written down ($((("$($_.Exception.Message)") -split "`n")[0]))" 'DarkGray'; return $false }
}
function Start-PimUpdaterOpenRun {
    <# This run moves the installation to -Version: written down before anything is done, and counted once per run. -From: the note it goes on with. $true = written. #>
    param([Parameter(Mandatory)][string]$Version, [int]$Sequence = 0, [AllowNull()][hashtable]$From = $null)
    if ($script:PimOpenRunOwn -and (Get-PimUpdateCodeVersion $script:PimOpenRun.version) -eq (Get-PimUpdateCodeVersion $Version)) {
        if ($Sequence) { $script:PimOpenRun.sequence = $Sequence }
        return (Save-PimUpdaterOpenRun -Record $script:PimOpenRun)
    }
    $soWas = $(if ($From) { $From } else { Read-PimUpdaterOpenRun })
    $soEnd = Get-PimUpdateOpenRunEnded -Version $soWas.version -StartedUtc $soWas.startedUtc -Execution "$($soWas.execution)" -Told ([bool]$soWas.told) -Outcome (Read-PimUpdaterOpenRunOutcome) -Executions $unExecs
    $soNew = Add-PimUpdateOpenRun -Record $soWas -Version $Version -Sequence $Sequence -Ended $soEnd -Execution "$unOwnExec"
    if ($soNew.runs -gt 1 -and $soEnd -eq 'no') {
        $soMem = $(if ($soWas.memory) { "; the most it used there: anon $($soWas.memory.anonMb) MB at '$($soWas.memory.at)'" } else { '' })
        Say "the run before did not end$(if ($soWas.step) { ": it was stopped at '$($soWas.step)'" })$soMem -- this is run $($soNew.runs) for version $Version" 'Yellow'
    }
    $script:PimOpenRun = $soNew; $script:PimOpenRunOwn = Save-PimUpdaterOpenRun -Record $soNew
    return $script:PimOpenRunOwn
}
function Open-PimUpdaterRunTo {
    <# This run is going to -Version: written down when that moves the version, or finishes one that was stopped. A night with nothing new and the way back write nothing. #>
    param([AllowEmptyString()][string]$Version = '', [int]$Sequence = 0)
    $oiTo = Get-PimUpdateCodeVersion $Version
    if ($script:PimWayBack -or -not $oiTo) { return }
    $oiWas = Read-PimUpdaterOpenRun
    if ($oiTo -ne (Get-PimUpdateCodeVersion "$($script:PimRunningVersion)") -or ((Test-PimUpdateOpenRunFresh -Record $oiWas) -and (Get-PimUpdateCodeVersion $oiWas.version) -eq $oiTo) -or (Get-PimUpdateCodeVersion "$($script:PimUpdateBegun)") -eq $oiTo) {
        if (-not (Start-PimUpdaterOpenRun -Version $Version -Sequence $Sequence)) { Say '  the update goes on; if it is stopped, the nightly run finishes it' 'DarkGray' }
    }
}
function Test-PimUpdaterFetch {
    <# Is the archive of -Version fetched in this run ($false: the updates switch, or it stopped working here)? It will be installed then, so that is written down before the fetch. #>
    param([string]$Version, [object]$Verified)
    if ((Get-PimUpdaterSwitchVerdict -Version $Version -Lane (Get-PimUpdateManifestLane -Verified $Verified -Version $Version)).stop -or (Get-PimUpdaterBrokenHold -Version $Version -Sequence ([int]$Verified.sequence)).hold) { return $false }
    # (a check that may only take an image for the same code throws any other version away)
    if (-not $script:PimUpdateNowPatchOnly) { Open-PimUpdaterRunTo -Version $Version -Sequence ([int]$Verified.sequence); Set-PimUpdaterRunPoint -At 'fetching the version' }
    return $true
}
function Stop-PimUpdaterOpenRun {
    <# This run records how it ended: its note is cleared, its highest memory stays. A note another run left behind is not touched. Never throws. #>
    try {
        $eoRec = $(if ($script:PimOpenRunOwn) { $script:PimOpenRun } else { Read-PimUpdaterOpenRun })
        if (-not $script:PimOpenRunOwn -and (-not $eoRec.read -or $eoRec.version -or -not $script:PimRunMemoryHighest)) { return }
        $eoRec.memory = $script:PimRunMemoryHighest
        if (Save-PimUpdaterOpenRun -Record $eoRec -Ended) { $script:PimOpenRunOwn = $false }
    } catch { }
}
function Set-PimUpdaterRunPoint {
    <# A fixed point of the run: one line about its memory (never a reason to stop or to wait), and the step in the run's own note. Never throws. #>
    param([Parameter(Mandatory)][string]$At)
    try {
        $rpM = Invoke-PimRunMemoryPoint -At $At -Highest $script:PimRunMemoryHighest
        foreach ($rpL in $rpM.lines) { Say $rpL 'DarkGray' }
        $script:PimRunMemoryHighest = $rpM.highest
        if ($script:PimOpenRunOwn) { $script:PimOpenRun.step = $At; $script:PimOpenRun.memory = $script:PimRunMemoryHighest; [void](Save-PimUpdaterOpenRun -Record $script:PimOpenRun) }
    } catch { }
}
Set-PimUpdaterRunPoint -At 'start'
# UPDATER-TENANT-1 (3.1.104, with BUG-LIVE-RIGHTS-TENANT-1): the updater job carries NO PIM_TenantId, so six checks got an empty
# tenant (a false "MISSING User Access Administrator" for a root scope, the support-app enrolment's other-tenant refusal skipped,
# '<tenant id>' in fix commands). ONE answer for the run: PIM_TenantId (env, then global) -> the tenant this job's managed identity
# signed in to (the token's tid) -> the subscription's tenantId (ARM GET). Only a known value is kept; '' = not known, as before.
$script:PimUpdaterTenantId = ''
function Get-PimUpdaterTenantIdOnce {
    param([string]$SubscriptionId = '')
    if ("$($script:PimUpdaterTenantId)".Trim()) { return "$($script:PimUpdaterTenantId)" }
    # 3.1.104 review nit (3.1.105): every source must be a GUID -- a value that is not one is skipped, never kept or passed on
    $guidRx = '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$'
    $t = ''
    foreach ($c in @("$($env:PIM_TenantId)".Trim(), "$($global:PIM_TenantId)".Trim(), "$($global:PIM_ManagedIdentityTenantId)".Trim())) {
        if ($c -match $guidRx) { $t = $c; break }
    }
    if (-not $t -and (Get-Command Resolve-PimUpdaterTenantId -ErrorAction SilentlyContinue)) {
        $t = "$(Resolve-PimUpdaterTenantId -SubscriptionId $SubscriptionId -Arm { param($m, $p, $b) if ("$m" -ne 'GET') { throw "the tenant read is read only (refused $m)" }; Invoke-PimArm -Method GET -Path $p })".Trim()
        if ($t -notmatch $guidRx) { $t = '' }
    }
    if ($t) { $script:PimUpdaterTenantId = $t }
    return $t
}
# 100.61: the image the as-built converge (2e) left caj-pim-asbuilt on THIS run ('' = it did not converge the job) -- the job
# roll (2b) skips that job when this equals the target image, instead of PATCHing it a second time (409 OperationInProgress).
$script:PimAsBuiltJobImageThisRun = ''
# OPEN-06: the database job converge of THIS run (step 2e-ter); after the job roll (2b) its image is READ BACK into it.
$script:PimDbInitResult = $null

# ---- 100.40 / framework 12.16 CONVERGE-DEFAULTS -- one step, two call sites -----------------------------------------
# 🔴 A changed install default reaches only NEW installs unless the updater brings the existing ones there (owner
# 2026-10-09, "important finding"). This is that step: 2a the tick's size + the database tier / max size (100.31 /
# 100.37), 2d the other install defaults the updater's identity can reach (engine/_shared/PIM-ConvergeDefaults.ps1).
# Called after the tick roll (step 2a below) AND on the 'ahead' exit -- an environment running ahead of its ring is
# healthy and must still converge; it used to exit before any of this ran. Never throws, never fails the update.
$script:PimSecUpdateRemoval = $null   # 3.1.72 review R4: this run's removal result (it runs ONCE per run)
function Invoke-PimUpdaterSecUpdateRemoval {
    <# Says ONCE per run when a caj-pim-secupdate (3.1.70-3.1.72) is left; it is not removed (ORDER-ONLY-ADD, owner 2026-12-27).
       Later callers (step 2e) get the same result. Returns the warning count. Never throws. #>
    if ($null -ne $script:PimSecUpdateRemoval) { return [int]$script:PimSecUpdateRemoval }
    $script:PimSecUpdateRemoval = 0
    try {
        if (Get-Command Invoke-PimSecUpdateConverge -ErrorAction SilentlyContinue) {
            $suArm = { param($m, $p, $b) $pp = ($p -split '\?')[0]; if ($m -eq 'GET') { try { return (Invoke-PimArm -Method GET -Path $pp -ApiVersion (Get-PimSecUpdateAcaApiVersion)) } catch { if ("$($_.Exception.Message)" -match '404|NotFound') { return $null }; throw } }; Invoke-PimArm -Method $m -Path $pp -ApiVersion (Get-PimSecUpdateAcaApiVersion) }
            $su = Invoke-PimSecUpdateConverge -SubscriptionId $sub -ResourceGroup $rg -Arm $suArm
            foreach ($l in @($su.lines)) { if ($l.level -ne 'info') { Say ("converge: " + $l.text) $(switch ($l.level) { 'changed' { 'Cyan' } 'warn' { 'Yellow' } default { 'DarkGray' } }) } }
            $script:PimSecUpdateRemoval = [int]$su.warnings
        }
    } catch { Say "  security image job not looked at: $($_.Exception.Message)" 'Yellow'; $script:PimSecUpdateRemoval = 1 }
    return [int]$script:PimSecUpdateRemoval
}

# ---- 2e-septies as ONE function, two call sites (SUPPORT-READ-DEPLOY-EXISTING-1, 3.1.93) ------------------------------------
# PRIVATE-SUPPORT-READ-1 v4 (owner decision 15f4b90b) -- THE SUPPORT READ PATH ON EXISTING INSTALLS. Called by the full update's
# converge step (2e-septies) AND, at most once an hour, by the 15-minute check / the nightly run with nothing to roll
# (Invoke-PimUpdaterSupportQueryQuick) when caj-pim-support-query is missing and the read identity's rights READ ok -- so a
# grant Invardia's Support app made is picked up within the hour, not at the next roll. No -Grant: the updater may not grant
# roles; a missing one is REPORTED (heartbeat Update.supportQuery 'waiting-grant'). Returns the converge result ($null = not run).
function Invoke-PimUpdaterSupportQueryConverge {
    param([string]$When = 'update', [scriptblock]$armSeam, [AllowNull()][string]$csSize)
    if (-not (Get-Command Invoke-PimSupportQueryConverge -ErrorAction SilentlyContinue)) { return $null }
    $sqN = Get-PimSupportQueryNames
    $sqAb = ''; try { $sqAb = Get-PimInstallName -Role asbuilt } catch { $sqAb = 'caj-pim-asbuilt' }
    $sqCtArm = $armSeam; $sqCtSub = "$sub"; $sqCtRg = "$rg"   # own names: the block runs below the converge, whose variables would win over $sub / $rg
    $sqCarry = $(if (Get-Command Add-PimCtLayerToResource -ErrorAction SilentlyContinue) { { param($n, $r) Add-PimCtLayerToResource -Arm $sqCtArm -SubscriptionId $sqCtSub -ResourceGroup $sqCtRg -Name $n -Resource $r -VaultName "$($env:PIM_KeyVaultName)".Trim() } } else { $null })
    $sqC = Invoke-PimSupportQueryConverge -SubscriptionId $sub -ResourceGroup $rg -EngineJob $tickJob -AsBuiltJob $sqAb -Arm $armSeam -BeforeWrite $sqCarry
    foreach ($l in @($sqC.lines)) { Say ("converge: " + $l.text) $(switch ($l.level) { 'changed' { 'Cyan' } 'warn' { 'DarkGray' } default { 'DarkGray' } }) }
    $sqOid = "$($sqC.reader.principalId)"; $sqCid = "$($sqC.reader.clientId)"
    if ($sqC.state -eq 'ok' -and "$csSize".Trim()) {
        $sqCs = "$csSize"
        # the oid registration (setup AND update): when the oid changed, the last one failed (at most hourly), or once a day
        $sqLast = $null; try { $sqLast = Get-PimSqlSetting -ConnectionString $sqCs -Name $sqN.registrationSetting; if ($sqLast -is [string] -and "$sqLast".Trim().StartsWith('{')) { $sqLast = "$sqLast" | ConvertFrom-Json } } catch { $sqLast = $null }
        $sqAge = 1e9; try { if ($sqLast -and "$($sqLast.atUtc)") { $sqAge = ([datetime]::UtcNow - ([datetimeoffset]::Parse("$($sqLast.atUtc)", [Globalization.CultureInfo]::InvariantCulture)).UtcDateTime).TotalHours } } catch { $sqAge = 1e9 }
        $sqDue = (-not $sqLast) -or ("$($sqLast.objectId)" -ne $sqOid) -or ((-not $sqLast.ok) -and $sqAge -ge 1) -or ($sqAge -ge 24)
        if ($sqDue) {
            $sqKey = Resolve-PimInvardiaInstallKey -GetSetting { param($nn) Get-PimSqlSetting -ConnectionString $sqCs -Name $nn }
            $sqIid = ''; try { $sqIid = "$(Get-PimSqlSetting -ConnectionString $sqCs -Name 'InstallId')".Trim().Trim('"') } catch { $sqIid = '' }
            $sqBase = ''; try { $sqBase = "$(Get-PimSqlSetting -ConnectionString $sqCs -Name 'LicenceRequestBaseUrl')".Trim().Trim('"') } catch { $sqBase = '' }
            $sqHttp = {
                param($m, $u, $h, $b)
                try { $r = Invoke-WebRequest -UseBasicParsing -Method $m -Uri $u -Headers $h -Body $b -ContentType 'application/json; charset=utf-8' -TimeoutSec 20 -MaximumRedirection 0; $rb = $null; try { $rb = "$($r.Content)" | ConvertFrom-Json } catch { $rb = $null }; return @{ status = [int]$r.StatusCode; body = $rb } }
                catch { $sc = 0; try { $sc = [int]$_.Exception.Response.StatusCode } catch { $sc = 0 }; if ($sc) { return @{ status = $sc; body = $null } }; throw }
            }
            $sqReg = Register-PimSupportQueryIdentity -BaseUrl $sqBase -InstallKey $sqKey -InstallId $sqIid -ObjectId $sqOid -Http $sqHttp
            Say ("support query ($When): read identity $($sqN.identityName) registered with Invardia: $($sqReg.reason)") $(if ($sqReg.ok) { 'DarkGray' } else { 'Yellow' })
            try { Set-PimSqlSetting -ConnectionString $sqCs -Name $sqN.registrationSetting -Value ([pscustomobject][ordered]@{ objectId = $sqOid; ok = [bool]$sqReg.ok; status = [int]$sqReg.status; reason = "$($sqReg.reason)"; atUtc = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }) }
            catch { Say "support query ($When): the registration record ($($sqN.registrationSetting)) was NOT written -- the next run registers again: $((("$($_.Exception.Message)") -split "`n")[0])" 'Yellow' }
        }
        # the read schema: deployed by the database job (it is inside the network, as the SQL admin) on its next full run
        $sqDeployed = $false
        try { $sqDeployed = ("$(Invoke-PimSqlScalar -ConnectionString $sqCs -Sql "SELECT CASE WHEN OBJECT_ID(N'[pimsupportread].[usp_SupportQueryJournal]') IS NOT NULL AND DATABASE_PRINCIPAL_ID(N'$($sqN.identityName)') IS NOT NULL THEN 1 ELSE 0 END")" -eq '1') } catch { $sqDeployed = $false }
        if (-not $sqDeployed -and (Test-PimSupportQueryGuid $sqCid) -and (Get-Command Set-PimAcaJobEnvValues -ErrorAction SilentlyContinue)) {
            $sqDb = 'ca-pim-dbinit'; try { $sqRec = Get-PimSqlSetting -ConnectionString $sqCs -Name 'InstallNames'; $sqDb = Get-PimDbInitJobName -ManagerApp $managerApp -Record $sqRec } catch { $sqDb = 'ca-pim-dbinit' }
            $sqWant = ConvertTo-Json -Compress -InputObject ([ordered]@{ clientId = $sqCid })
            $sqHave = ''
            try { $sqJ = & $armSeam 'GET' "/subscriptions/$sub/resourceGroups/$rg/providers/Microsoft.App/jobs/$sqDb`?api-version=2025-01-01" $null; foreach ($c in @($sqJ.properties.template.containers)) { foreach ($e in @($c.env)) { if ("$($e.name)" -eq $sqN.dbinitEnv) { $sqHave = "$($e.value)" } } } } catch { $sqHave = '' }
            if ($sqHave -cne $sqWant) {
                try { [void](Set-PimAcaJobEnvValues -SubscriptionId $sub -ResourceGroup $rg -JobName $sqDb -Values ([ordered]@{ $($sqN.dbinitEnv) = $sqWant })); Say "support query ($When): the database job $sqDb deploys the read schema on its next full run ($($sqN.dbinitEnv) set)" 'Cyan' }
                catch { Say "support query ($When): the database job could not be asked to deploy the read schema: $((("$($_.Exception.Message)") -split "`n")[0])" 'DarkGray' }
            } else { Say "support query ($When): the read schema is not deployed yet -- the database job $sqDb deploys it on its next full run" 'DarkGray' }
        }
    }
    Say ("support query ($When): job $($sqC.state), the read identity's rights $($sqC.rights)$(if ($sqC.state -ne 'ok' -or $sqC.rights -ne 'ok') { ' -- the support read stays unavailable until setup / the Support app gives them (Deploy-PimSupportQueryJob.ps1)' })") 'DarkGray'
    return $sqC
}

function Get-PimUpdaterSupportLevel {
    # SUPPORT-READ-DEPLOY-EXISTING-1: Invardia's support level word as THIS run's consent step read it ($scRun, OPEN-01), else
    # the recorded one (pim.Settings SupportConsentState). '' = not known (the path is then judged by its rights alone).
    param([AllowNull()][string]$Cs)
    try { if ($scRun -and $scRun.record -and "$($scRun.record.consent)".Trim()) { return "$($scRun.record.consent)".Trim().ToLowerInvariant() } } catch { }
    if ("$Cs".Trim() -and (Get-Command Get-PimSupportConsentStateSetting -ErrorAction SilentlyContinue)) {
        try { $l = Get-PimSqlSetting -ConnectionString $Cs -Name (Get-PimSupportConsentStateSetting); if ($l -is [string] -and "$l".Trim().StartsWith('{')) { $l = "$l" | ConvertFrom-Json }; if ($l -and "$($l.consent)".Trim()) { return "$($l.consent)".Trim().ToLowerInvariant() } } catch { }
    }
    return ''
}

function Save-PimUpdaterSupportQueryPath {
    # SUPPORT-READ-DEPLOY-EXISTING-1: the record the heartbeat reads (Update.supportQuery) and the quick check's hourly clock.
    param([AllowNull()][string]$Cs, [AllowNull()]$Record, [string]$When = 'update')
    if (-not "$Cs".Trim() -or $null -eq $Record) { return }
    try { Set-PimSqlSetting -ConnectionString $Cs -Name (Get-PimSupportQueryPathSetting) -ValueJson (ConvertTo-Json -Compress -InputObject $Record) }
    catch { Say "support query ($When): the path record ($(Get-PimSupportQueryPathSetting)) was NOT written -- the next check reads it again: $((("$($_.Exception.Message)") -split "`n")[0])" 'DarkGray' }
}

function Invoke-PimUpdaterSupportQueryQuick {
    <# SUPPORT-READ-DEPLOY-EXISTING-1 (3.1.93): the 15-minute check (and the nightly run with nothing to roll) -- at most once an
       hour: support level none = 'off'; the job there = 'present'; the job MISSING and the read identity's rights READ ok = the
       2e-septies converge runs once (Invoke-PimSupportQueryQuickCheck); the rights missing = 'waiting-grant', nothing written in
       Azure and NOTHING granted. Silent unless the converge ran. Never fails the run. #>
    param([string]$When = '15-minute check')
    try {
        if (-not (Get-Command Invoke-PimSupportQueryQuickCheck -ErrorAction SilentlyContinue)) { return }
        $qCs = Get-PimUpdaterStoreCsHealed
        if (-not "$qCs".Trim()) { return }   # no store = no hourly clock: nothing here (the full update converges)
        $qArm = { param($m, $p, $b) if ($null -ne $b) { Invoke-PimArm -Method $m -Path $p -Body $b } else { Invoke-PimArm -Method $m -Path $p } }
        $qRec = $null; try { $qRec = Get-PimSqlSetting -ConnectionString $qCs -Name (Get-PimSupportQueryPathSetting) } catch { $qRec = $null }
        $qAb = ''; try { $qAb = Get-PimInstallName -Role asbuilt } catch { $qAb = 'caj-pim-asbuilt' }
        $qr = Invoke-PimSupportQueryQuickCheck -Record $qRec -SupportLevel (Get-PimUpdaterSupportLevel -Cs $qCs) `
                  -Readiness { Get-PimSupportQueryReadiness -SubscriptionId $sub -ResourceGroup $rg -EngineJob $tickJob -AsBuiltJob $qAb -Arm $qArm } `
                  -Converge { Invoke-PimUpdaterSupportQueryConverge -When $When -armSeam $qArm -csSize $qCs }
        if ($qr.record) { Save-PimUpdaterSupportQueryPath -Cs $qCs -Record $qr.record -When $When }
        if ("$($qr.line)") { Say $qr.line $(if ($qr.ran -and "$($qr.record.job)" -eq 'present') { 'Cyan' } else { 'DarkGray' }) }
    } catch { Say "support query ($When): not checked ($((("$($_.Exception.Message)") -split "`n")[0]))" 'DarkGray' }
}

function Save-PimUpdaterEngineSizing {
    <# ENGINE-SIZE-1: the engine's size as this run read (or wrote) it -> pim.Settings 'EngineSizingFact', for the heartbeat. Reporting only: it
       never fails the update, and a fact that could not be written is said. -Result = Invoke-PimJobSizingUpdate's. #>
    param([AllowNull()][object]$Cs, [AllowNull()][object]$Result)
    if (-not "$Cs".Trim() -or -not $Result -or -not $Result.PSObject.Properties['job'] -or -not $Result.job) { return }
    $esCs = "$Cs"
    $esr = Save-PimEngineSizingFact -Job $Result.job -Size $(if ($Result.changed) { $Result.size }) -Raised "$($Result.raised)" -From "$($Result.from)" `
               -Pinned ([bool]$(if ($Result.size) { $Result.size.Source -eq 'customer' } else { Test-PimEngineSizePinned -Tags $Result.job.tags -Job $tickJob })) `
               -GetSetting { param($n) Get-PimSqlSetting -ConnectionString $esCs -Name $n } -SetSetting { param($n, $j) Set-PimSqlSetting -ConnectionString $esCs -Name $n -ValueJson $j }
    if (-not $esr.written -and "$($esr.reason)" -match '^not recorded') { Say "  engine size for the report: $($esr.reason) -- the update is not affected" 'DarkGray' }
}

function Invoke-PimUpdaterEngineSizeGuard {
    <# ENGINE-SIZE-1: the 15-minute check raises an engine that ran out of memory, ONE step (1 / 2 -> 2 / 4 -> 4 / 8). Before it only the nightly
       run did: a small engine could then be without a good run for a day. It only raises; it counts nothing and lowers nothing. The write is
       behind the same marker as every other write of a whole job (the shared image-update job may be swapping). Silent unless it raised or could not.
       Never fails the run. #>
    param([string]$When = '15-minute check')
    try {
        $gCs = Get-PimUpdaterStoreCsHealed; if (-not "$gCs".Trim()) { return }
        $gRuns = @(); $gRaw = Get-PimSqlSettingRaw -ConnectionString $gCs -Name 'JobRunHistory'
        if ("$gRaw".Trim()) { $gT = "$gRaw" | ConvertFrom-Json; if ($gT -is [string]) { $gT = $gT | ConvertFrom-Json }; $gRuns = @($gT) }
        $gEnv = @{}; foreach ($ev in [Environment]::GetEnvironmentVariables().GetEnumerator()) { $gEnv["$($ev.Key)"] = "$($ev.Value)" }
        $gArm = { param($m, $p, $b) if ($script:PimIuAdopt) { $b = Add-PimIuBodyTags -Method $m -Path $p -Body $b -ManagerImage "$($script:PimIuManagerImage)" -ManagerCode "$($script:PimRunningVersion)" }; if ($null -ne $b) { Invoke-PimArm -Method $m -Path $p -Body $b } else { Invoke-PimArm -Method $m -Path $p } }
        $gA = @{ SubscriptionId = $sub; ResourceGroup = $rg; JobName = $tickJob; Arm = $gArm; Runs = $gRuns; Environment = $gEnv; FollowJobs = @('caj-pim-wake'); GuardOnly = $true }
        $gr = Invoke-PimJobSizingUpdate @gA -CheckOnly
        if ($gr.needed) {
            $gBox = @{ r = $null }
            Invoke-PimUpdaterMarkedWrite -Tries 2 -Write { $gBox.r = Invoke-PimJobSizingUpdate @gA }
            $gr = $gBox.r
            foreach ($l in @($gr.log)) { Say "  engine size: $l" 'DarkGray' }
            Say "engine size ($When): $($gr.detail)" $(if ($gr.changed) { 'Cyan' } else { 'Yellow' })
        } elseif (-not $gr.ok) { Say "engine size ($When): $($gr.detail)" 'DarkGray' }
        Save-PimUpdaterEngineSizing -Cs $gCs -Result $gr
    } catch { Say "engine size ($When): not checked ($((("$($_.Exception.Message)") -split "`n")[0])) -- the next check tries again" 'Yellow' }
}

function Invoke-PimUpdaterEngineAudience {
    <# 3.1.97: the sign-in audience on every job that runs the engine, read back (PIM-EngineAudience.ps1). Once per run; a failure is
       a named finding, ENGINE-AUDIENCE-NOT-SET, in the log and the run record. Returns the result. Never throws. #>
    if ($script:PimEngineAudienceResult -and $script:PimEngineAudienceResult.ok) { return $script:PimEngineAudienceResult }
    try {
        $eaApp = Invoke-PimArm -Method GET -Path "/subscriptions/$sub/resourceGroups/$rg/providers/Microsoft.App/containerApps/$managerApp" -ApiVersion $script:PimAcaApi
        $eaRes = Set-PimEngineAudience -ManagerApp $eaApp -Jobs @(Get-PimAcaJobs -SubscriptionId $sub -ResourceGroup $rg) -TickJob $tickJob -SetEnv { param($j, $v) Set-PimAcaJobEnvValues -SubscriptionId $sub -ResourceGroup $rg -JobName $j -Values $v }
    } catch { $eaRes = @{ ok = $false; state = 'unknown'; set = @(); already = @(); failed = @(); line = "sign-in audience on the engine jobs: could not be checked ($((("$($_.Exception.Message)") -split "`n")[0]))" } }
    $script:PimEngineAudienceResult = $eaRes
    if ($eaRes.ok) { Say $eaRes.line $(if (@($eaRes.set).Count) { 'Green' } else { 'DarkGray' }) } else { Say "ENGINE-AUDIENCE-NOT-SET: $($eaRes.line)" 'Yellow' }
    return $eaRes
}

function Invoke-PimUpdaterConvergeStep {
    param([string]$When = 'update')
    # FLEET-SETUPSTEPS: the results the setup-step facts (2g) are read from; $null = that step did not run this time.
    $cv = $null; $si = $null; $ab = $null; $sa = $null; $db = $null; $dlu = $null
    $script:PimSqlTierResult = $null     # OPEN-27: this run's database tier result ($null = not read -> setupSteps 'sql-tier' unknown)
    $csSize = $null; try { $csSize = Get-PimSqlConnectionString } catch { $csSize = $null }
    if (-not "$csSize".Trim()) {
        # the test-tenant shape (no PIM_SqlServer on this job): the Manager names the store -- same self-heal as the schema step.
        try {
            $heal = Resolve-PimUpdaterStoreSettings -JobServer "$($global:PIM_SqlServer)" -JobDatabase "$($global:PIM_SqlDatabase)" `
                        -ManagerStore (Get-PimAcaStoreSettings -Resource $app) -ManagerApp $managerApp
            if ($heal.source -eq 'manager' -and "$($heal.server)".Trim()) {
                Set-Variable -Name 'PIM_SqlServer' -Scope Global -Value "$($heal.server)"
                if ("$($heal.database)".Trim()) { Set-Variable -Name 'PIM_SqlDatabase' -Scope Global -Value "$($heal.database)" }
                try { $csSize = Get-PimSqlConnectionString } catch { $csSize = $null }
            }
        } catch { }
    }
    # SHARED-IMAGE-JOB-ADOPT-1: a job definition a converge step writes keeps its tags and carries its code version in the same write
    $armSeam = { param($m, $p, $b) if ($script:PimIuAdopt) { $b = Add-PimIuBodyTags -Method $m -Path $p -Body $b -ManagerImage "$($script:PimIuManagerImage)" -ManagerCode "$($script:PimRunningVersion)" }; if ($null -ne $b) { Invoke-PimArm -Method $m -Path $p -Body $b } else { Invoke-PimArm -Method $m -Path $p } }
    $cvChanged = 0; $cvWarnings = 0; $abChanged = 0; $abWarnings = 0
    # FLEET-ASBUILT-REPORT: the as-built state of this run, for the heartbeat setupSteps (Get-PimAsBuiltSetupState's shape)
    $script:PimAsBuiltSetupState = [ordered]@{ storage = 'unknown'; rights = 'unknown'; detail = 'installation documentation: not converged this run' }
    # ---- 2a. 100.31 / framework 12.15 -- THE TICK'S SIZE FOR THIS TENANT, ON EVERY UPDATE -------------------------------
    # Same rule as the install (engine/_shared/PIM-TenantSizing.ps1): users + groups + service principals by Graph $count,
    # else the counts recorded on the job; raise only; PIM_Bootstrap_*_Tick on this job wins. SELF-CORRECT: a run that ran
    # out of memory or hit the time limit since the job was last sized raises it one band and one timeout step (max 6 h).
    # The pim.Settings database: Basic -> S0 (raise only; owner 2026-10-09: S0 for every install, Pro too; never on a database
    # tagged pim-sql-tier-pin) and EVERY Standard database gets its 250 GB max size (100.37: a tier raise does not grow it;
    # an existing DB at 2 GB is fixed HERE, on its next update).
    # 100.114 (owner 2026-10-12): the database default is S3 now -- below S3 -> S3, raise only -- and the Manager web app is
    # 4 CPU / 8 GiB; both defaults are defined once, in engine/_shared/PIM-TenantSizing.ps1.
    try {
        $runs = @(); $runsRead = $false   # ENGINE-SIZE-1: a history that was not read never lets the engine go down
        if ($csSize) {
            try { $rawRuns = Get-PimSqlSettingRaw -ConnectionString $csSize -Name 'JobRunHistory'; if ("$rawRuns".Trim()) { $tmpRuns = "$rawRuns" | ConvertFrom-Json; if ($tmpRuns -is [string]) { $tmpRuns = $tmpRuns | ConvertFrom-Json }; $runs = @($tmpRuns); $runsRead = $true } }
            catch { Say "  sizing: the run history could not be read ($($_.Exception.Message)) -- no self-correct this run" 'Yellow' }
        }
        $graphSeam = { param($p) Invoke-PimGraph -Path $p -Headers @{ ConsistencyLevel = 'eventual' } }
        $envMap = @{}; foreach ($ev in [Environment]::GetEnvironmentVariables().GetEnumerator()) { $envMap["$($ev.Key)"] = "$($ev.Value)" }
        $stored = $null   # 2.4.544: the counts the tick recorded -- the fallback when this identity's Graph count is refused (403)
        if ($csSize) { try { $rawC = Get-PimSqlSettingRaw -ConnectionString $csSize -Name 'TenantObjectCounts'; if ("$rawC".Trim()) { $stored = "$rawC" | ConvertFrom-Json; if ($stored -is [string]) { $stored = $stored | ConvertFrom-Json } } } catch { $stored = $null } }
        $sz = Invoke-PimJobSizingUpdate -SubscriptionId $sub -ResourceGroup $rg -JobName $tickJob -Arm $armSeam -Graph $graphSeam -Runs $runs -RunsRead $runsRead -Environment $envMap -StoredCounts $stored -FollowJobs @('caj-pim-wake')
        foreach ($l in @($sz.log)) { Say "  sizing: $l" 'DarkGray' }
        Say ("sizing: $($sz.detail)") $(if (-not $sz.ok) { 'Yellow' } elseif ($sz.changed) { 'Cyan' } else { 'DarkGray' })
        Save-PimUpdaterEngineSizing -Cs $csSize -Result $sz
        # framework 12.24 JOB-RUN-LIMIT (owner 2026-10-15): every PIM job in this resource group -> the 7-day maximum run limit.
        # Raise only; never fails the update.
        try {
            $rl = Invoke-PimJobRunLimitUpdate -SubscriptionId $sub -ResourceGroup $rg -Arm $armSeam
            foreach ($l in @($rl.log)) { Say "  run limit: $l" 'DarkGray' }
            Say ("run limit: $($rl.detail)") $(if (-not $rl.ok) { 'Yellow' } elseif (@($rl.changed).Count) { 'Cyan' } else { 'DarkGray' })
        } catch { Say "  run limit: not checked: $($_.Exception.Message)" 'Yellow' }
        # JOB-RUN-LIMIT setup control 'run-limits' (3.1.92): READ ONLY, after the raise above -- every PIM job is 604800 or a
        # declared install exception within its max (Read-PimJobRunLimitFact). Recorded in UpdateState.setupFacts by step 2g;
        # the control reads it (engine/_shared/PIM-UplinkSetup.ps1). A failed read = unknown, never ok.
        try {
            $script:PimRunLimitFact = Read-PimJobRunLimitFact -SubscriptionId $sub -ResourceGroup $rg -Arm $armSeam
            Say ("run limit check: $($script:PimRunLimitFact.runLimits) -- $($script:PimRunLimitFact.runLimitsDetail)") $(if ("$($script:PimRunLimitFact.runLimits)" -eq 'ok') { 'DarkGray' } else { 'Yellow' })
        } catch { $script:PimRunLimitFact = [ordered]@{ runLimits = 'unknown'; runLimitsDetail = 'the run limits were not checked this run' } }
        # PIM 100.166 (a): the pull / publish jobs learn their own id (PIM_JobId) and get 'Reader' on themselves where this
        # identity may grant it (else a plain note). Never fails the update.
        try {
            $si = Invoke-PimJobSelfIdUpdate -SubscriptionId $sub -ResourceGroup $rg -Arm $armSeam
            foreach ($l in @($si.log) + @($si.notes)) { Say "  own run status: $l" 'DarkGray' }
            Say ("own run status: $($si.detail)") $(if (-not $si.ok) { 'Yellow' } elseif (@($si.envSet).Count) { 'Cyan' } else { 'DarkGray' })
        } catch { Say "  own run status: not checked: $($_.Exception.Message)" 'Yellow' }
        # PIM 100.114 (owner 2026-10-12: "4 CPU / 8 GB at all ring 1+2 installs") -- THE MANAGER WEB APP'S SIZE, ON EVERY UPDATE.
        # Raise only; PIM_Bootstrap_Cpu_Manager / PIM_Bootstrap_Memory_Manager on this job wins. A run that rolled the Manager
        # carried the size in the roll's own write (step 1), so this finds nothing to change and reads the result back; a run
        # that rolled nothing (ahead of its ring, already on the image) does the one write here. Never fails the update.
        try {
            $mgrSz = Invoke-PimManagerAppSizeUpdate -SubscriptionId $sub -ResourceGroup $rg -AppName $managerApp -ContainerName $container -Arm $armSeam -Environment $envMap
            foreach ($l in @($mgrSz.log)) { Say "  sizing: $l" 'DarkGray' }
            Say ("sizing: $($mgrSz.detail)") $(if (-not $mgrSz.ok) { 'Yellow' } elseif ($mgrSz.changed) { 'Cyan' } else { 'DarkGray' })
        } catch { Say "  sizing: the Manager web app's size was not checked: $($_.Exception.Message)" 'Yellow' }
        $sqlSrv =$(if ("$($env:PIM_SqlServer)".Trim()) { "$($env:PIM_SqlServer)".Trim() } else { "$($global:PIM_SqlServer)".Trim() })
        $sqlDb = $(if ("$($env:PIM_SqlDatabase)".Trim()) { "$($env:PIM_SqlDatabase)".Trim() } elseif ("$($global:PIM_SqlDatabase)".Trim()) { "$($global:PIM_SqlDatabase)".Trim() } else { 'PimPlatform' })
        $sqlSz = Invoke-PimSqlTierUpdate -SubscriptionId $sub -Server $sqlSrv -Database $sqlDb -Arm $armSeam
        $script:PimSqlTierResult = $sqlSz     # OPEN-27: read by step 2g (setupSteps 'sql-tier')
        # A database pinned below the product tier is NOT changed (the pin tag cannot say who pinned it) -- it is said in
        # yellow, every update, so support can act: "database is pinned at <tier>, the new default is S3 - not changed".
        # OPEN-27 (3.0.50): the raise above is unchanged (owner 2026-10-12) and behind PimSqlTierUpdaterRaiseEnabled (on); where
        # support switched it off, a database below S3 is said in yellow too ("... below the product tier S3 -- not raised by the updater").
        Say ("sizing: $($sqlSz.detail)") $(if (-not $sqlSz.ok -or $sqlSz.pinnedBelowDefault -or $sqlSz.belowDefault) { 'Yellow' } elseif ($sqlSz.changed) { 'Cyan' } else { 'DarkGray' })
    } catch { Say "  sizing skipped: $($_.Exception.Message)" 'Yellow' }
    # ---- 2d. 100.40 -- THE OTHER INSTALL DEFAULTS (alert recipients, immediate engine start, the install's role checks) ----
    try {
        $storeSeam = $null
        if ("$csSize".Trim()) {
            $cvCs = "$csSize"
            $storeSeam = {
                param($op, $name, $value)
                switch ($op) {
                    # DATA-PIM-001: 'ManagerAccess' = the active grants of pim.AccessGrant (the settings row is no longer read)
                    'get'   { if ($name -eq 'ManagerAccess') { return (Get-PimAccessGrantModel -ConnectionString $cvCs) }; return (Get-PimSqlSetting -ConnectionString $cvCs -Name $name) }
                    'set'   { Set-PimSqlSetting -ConnectionString $cvCs -Name $name -Value $value; return $null }
                    'audit' {
                        $act = if ($value -is [System.Collections.IDictionary] -and $value.Contains('action')) { "$($value['action'])" } elseif ($name -eq 'Alerting') { 'settings.alerting.save' } else { "settings.$name".ToLowerInvariant() }
                        Write-PimSqlAuditEvent -ConnectionString $cvCs -Actor $selfJob -ActorSource 'update' -Action $act -Target $name -Before $value.before -After $value.after
                        return $null
                    }
                }
            }
        }
        $graphGet = { param($p) Invoke-PimGraph -Path ('/' + "$p".TrimStart('/')) }
        # PIM 95.2k: the Azure scopes the store defines -> the engine's Azure rights are REPORTED (never granted here: the
        # updater may not grant roles; Confirm-PimInstall's repair, run by a person, grants them).
        $eaRows = @{ error = 'no store connection' }
        if ("$csSize".Trim()) {
            try { $eaRows = @{ assignments = @(Get-PimSqlRows -ConnectionString $csSize -Entity 'PIM-Assignments-Azure-Resources'); definitions = @(Get-PimSqlRows -ConnectionString $csSize -Entity 'PIM-Definitions-Resources') } }
            catch { $eaRows = @{ error = ((("$($_.Exception.Message)") -split "`n")[0]).Trim() } }
        }
        $cv = Invoke-PimUpdateConvergeDefaults -SubscriptionId $sub -ResourceGroup $rg -ManagerApp $managerApp -TickJob $tickJob -UpdaterJob "$selfJob" `
                  -Arm $armSeam -Store $storeSeam -Graph $graphGet -SqlServer "$($global:PIM_SqlServer)" -TenantId (Get-PimUpdaterTenantIdOnce -SubscriptionId $sub) `
                  -AlertRecipientsScript (Join-Path $solRoot 'tools/setup/Set-PimAlertRecipients.ps1') -EngineAzureRows $eaRows
        # ENGINE-RIGHT-LEFT-1: a right the engine still has on this job is said once a day; $cv.lines stays whole (the setup step reads it)
        $erWas = $null; if ("$csSize".Trim()) { try { $erWas = Get-PimSqlSetting -ConnectionString $csSize -Name (Get-PimEngineRightLeftSetting) } catch { $erWas = $null } }
        $erL = Get-PimEngineRightLeftLines -Lines @($cv.lines) -Stored $erWas
        foreach ($l in @($erL.lines)) { Say ("converge: " + $l.text) $(switch ($l.level) { 'changed' { 'Cyan' } 'warn' { 'Yellow' } default { 'DarkGray' } }) }
        if ($erL.save -and "$csSize".Trim()) { try { [void](Set-PimSqlSetting -ConnectionString $csSize -Name (Get-PimEngineRightLeftSetting) -ValueJson $erL.save) } catch { Say "  the next run says the engine's right again: $((("$($_.Exception.Message)") -split "`n")[0])" 'DarkGray' } }
        # FLEET-ASBUILT-REPORT: the "to fix by hand" summary is said after step 2e, so the as-built warnings are counted too.
        $cvChanged = [int]$cv.changed; $cvWarnings = [int]$cv.warnings - [int][bool]$erL.quiet
    } catch { Say "  converge skipped: $($_.Exception.Message)" 'Yellow' }
    # ---- 2d-perm. REQUIREMENTS 95.2i -- THE ENGINE'S RIGHTS vs. WHAT THIS VERSION NEEDS (report only) ---------------------
    # A newer version can need a Graph permission (or an Azure right) the engine identity was never given: the roll went
    # through and nothing said so (2.4.419 -> 2.4.519). Read the engine's Graph app roles (live, else the Manager's last real
    # check) and its Azure rights at the tenant root; judge them with the SAME functions the Manager's banner uses; say what
    # is missing with the exact Grant-PimEnginePermissions command, and record it in this run's record (Send-PimUpdateOutcome
    # -> UpdateState.enginePermissions), which the Manager's update panel and permission banner read.
    # RULE: the updater may not grant roles -- this step only READS (GET over ARM and Graph, a get from pim.Settings). A read that
    # fails is a yellow line, never a stop; the step never fails the update. The list it judges against is the one in THIS
    # updater's code -- after a roll the follow-up run on the new updater image (step 4) checks against the new release's.
    try {
        $epVer = ''; try { $epVer = "$(Get-Content -LiteralPath (Join-Path $solRoot 'VERSION') -Raw -ErrorAction Stop)".Trim() } catch { $epVer = '' }
        $epAzDefs = -1
        if ("$csSize".Trim() -and (Get-Command Get-PimSqlRows -ErrorAction SilentlyContinue)) {
            try { $epAzDefs = @(Get-PimSqlRows -ConnectionString $csSize -Entity 'PIM-Assignments-Azure-Resources').Count } catch { $epAzDefs = -1 }
        }
        $epGraph = { param($p) Invoke-PimGraph -All -Path ('/' + "$p".TrimStart('/')) }
        $epStore = $null
        if ("$csSize".Trim()) { $epCs = "$csSize"; $epStore = { param($op, $name, $value) if ($op -eq 'get') { return (Get-PimSqlSetting -ConnectionString $epCs -Name $name) } } }
        # PERMISSIONS-FEATURE-GRANTS-1: the features that carry Graph rights, read from THIS install's store with the engine's own
        # rule (stored value wins, else rows present, else the catalog default). A failed read = not known (never "off").
        $epFeat = @{}; foreach ($k in @(@((Get-PimGraphFeatureRights).Values) | Select-Object -Unique)) { $epFeat["$k"] = $null }
        if ("$csSize".Trim()) {
            try {
                if (-not (Get-Command Resolve-PimFeatureGate -ErrorAction SilentlyContinue)) { . (Join-Path $solRoot 'engine\_shared\PIM-FeatureCatalog.ps1') }
                $epFcs = "$csSize"
                $epFeat = Resolve-PimGraphFeatureStates -GatesRaw (Get-PimSqlSettingRaw -ConnectionString $epFcs -Name 'FeatureGates') -DataPresent {
                    param([string[]]$Entities)
                    $p = @{}; $names = @(); for ($i = 0; $i -lt @($Entities).Count; $i++) { $p["e$i"] = "$(@($Entities)[$i])"; $names += "@e$i" }
                    ("$(Invoke-PimSqlScalar -ConnectionString $epFcs -Sql ('SELECT TOP 1 1 FROM pim.Rows WHERE Entity IN ({0})' -f ($names -join ',')) -Parameters $p)" -eq '1')
                }
            } catch { Say "  engine permissions: the feature states could not be read ($($_.Exception.Message)) -- feature rights judged as not known" 'Yellow' }
        }
        $ep = Invoke-PimUpdaterEnginePermissionCheck -SubscriptionId $sub -ResourceGroup $rg -TickJob $tickJob -TenantId (Get-PimUpdaterTenantIdOnce -SubscriptionId $sub) `
                  -Version $epVer -Arm $armSeam -Graph $epGraph -Store $epStore -AzureDelegationCount $epAzDefs -UpdaterName $selfJob -FeatureOn $epFeat
        foreach ($l in @($ep.lines)) { Say ("  " + $l.text) $(if ($l.level -eq 'warn') { 'Yellow' } else { 'DarkGray' }) }
        if ("$($ep.fix)".Trim()) { foreach ($fl in @("$($ep.fix)" -split "`n")) { Say ("    " + $fl) 'Yellow' } }
        Say ("engine permissions ($When): $($ep.headline)") $(switch ($ep.state) { 'missing' { 'Yellow' } 'unknown' { 'Yellow' } default { 'DarkGray' } })
        $script:PimEnginePermissionCheck = $ep.record
    } catch { Say "  engine permissions not checked: $($_.Exception.Message)" 'Yellow' }
    # ---- 2d-api. SUPPORT-FIX-API-1 (framework 12.30) + SETTINGS-API-1 hardening (12.31 rules 2 / 4 / 5) ------------------
    # ENROL the one service principal tagged InvardiaSupport in PIM's OWN listed-applications store with the PIM role Support
    # (never Admin / Reader; more than one tagged = refused; none = information), READ BACK. Then READ (GET only) the API
    # application's idtyp claim, its assignment-required flag and the support app's Entra app-role assignment, and store them
    # (ManagerApiHardening). The updater holds no AppRoleAssignment right and never assigns an app role or writes a manifest:
    # a missing item is a setup step with the command a customer admin runs (Set-PimManagerApiAuth.ps1). Never fails the update.
    try {
        if ("$csSize".Trim() -and (Get-Command Invoke-PimManagerApiHardeningCheck -ErrorAction SilentlyContinue)) {
            $apiAud = ''
            try {
                $apiCa = Invoke-PimArm -Method GET -ApiVersion $script:PimAcaApi -Path "/subscriptions/$sub/resourceGroups/$rg/providers/Microsoft.App/containerApps/$managerApp"
                foreach ($apiC in @($apiCa.properties.template.containers)) { foreach ($apiE in @($apiC.env)) { if ("$($apiE.name)" -eq 'PIM_API_APP_AUDIENCE' -and "$($apiE.value)".Trim()) { $apiAud = "$($apiE.value)" } } }
            } catch { $apiAud = '' }
            $apiId = ''; $apiM = [regex]::Match("$apiAud", '[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}'); if ($apiM.Success) { $apiId = $apiM.Value }
            $apiGraph = { param($p) Invoke-PimGraph -Path ('/' + "$p".TrimStart('/')) }
            $apiTid = Get-PimUpdaterTenantIdOnce -SubscriptionId $sub
            $apiHd = Invoke-PimManagerApiHardeningCheck -ConnectionString "$csSize" -Graph $apiGraph -TenantId $apiTid -ApiAppId $apiId
            foreach ($l in @($apiHd.lines)) { Say ("  " + $l) $(if ("$l" -match 'refused|FAILED|not done') { 'Yellow' } else { 'DarkGray' }) }
        }
    } catch { Say "  support app enrolment / API hardening not checked: $($_.Exception.Message)" 'Yellow' }
    # ---- 2d-esb. ENV-SUPERADMIN-BIND-1 (Invardia 2026-11-22, security) -- PIM_SuperAdmins BOUND TO ENTRA OBJECT IDS ----------
    # The Manager grants SuperAdmin from its container setting PIM_SuperAdmins only to the person whose verified object id is
    # bound here (engine/_shared/PIM-EnvSuperAdminBind.ps1). Each name is resolved ONCE through this job's User.ReadBasic.All
    # (no new right), recorded in pim.Settings 'EnvSuperAdminBinding' and read back; counts only in the log. It runs FIRST
    # BEFORE the Manager rolls (Invardia 2026-11-22: "move the binding BEFORE the Manager roll"; the record is inert until the
    # new Manager reads it), and again here (a no-op once bound; it picks up a name added since). Never fails the update.
    Invoke-PimUpdaterEsbStep -When 'converge'
    # DATA-PIM-001 step 0-ag again in the converge: the mirror is re-synced (only what changed in the old list is written)
    # ACCESS-COPY-WARN-REPORT-1: a copy that did not complete counts in this run's "to fix by hand", like the other steps' warnings
    $agCv = Invoke-PimUpdaterAccessGrantStep -When 'converge'
    if ($agCv.copied -eq $false) { $cvWarnings++ }
    # ---- 2d-bis. CR5 step 1 (framework §12.11c item 6, PIM 100.149) -- THE INSTALL RECORD ------------------------------------
    # pim.Settings 'InstallNames' = the names THIS install runs with, from what the updater was deployed with (its variables)
    # and the as-built job's name. Existing installs record TODAY's names -- nothing is renamed; every reader
    # (Get-PimInstallName) answers the same as before. Written only when it changes. Never fails the update.
    try {
        if ($storeSeam -and (Get-Command New-PimInstallNamesRecord -ErrorAction SilentlyContinue)) {
            $inCur = & $storeSeam 'get' 'InstallNames' $null
            $inNames = @{ web = $managerApp; engine = $tickJob; updater = $selfJob
                          sqlAdminGroup = $(if ("$($env:PIM_SqlAdminGroupName)".Trim()) { "$($env:PIM_SqlAdminGroupName)".Trim() } else { Get-PimInstallName -Role sqlAdminGroup -NoRecord })
                          asbuilt = (Get-PimInstallName -Role asbuilt -Record $inCur); asbuiltIdentity = (Get-PimInstallName -Role asbuiltIdentity -Record $inCur)
                          # OPEN-06: the database job + its dedicated identity (a new-name install: caj-pim-dbinit)
                          dbinit = (Get-PimDbInitJobName -ManagerApp $managerApp -Record $inCur); dbinitIdentity = (Get-PimInstallName -Role dbinitIdentity -Record $inCur) }
            $inRec = New-PimInstallNamesRecord -Names $inNames -Current $inCur
            if ($inRec.changed) {
                & $storeSeam 'set' 'InstallNames' ([pscustomobject]$inRec.record) | Out-Null
                Say ("install record: InstallNames stored (" + ((@($inRec.record.Keys) | Where-Object { $_ -ne 'recordedUtc' } | ForEach-Object { "$_=$($inRec.record[$_])" }) -join ', ') + ")") 'Cyan'
            } else { Say 'install record: InstallNames unchanged' 'DarkGray' }
        }
    } catch { Say "  install record not written: $($_.Exception.Message)" 'Yellow' }
    # ---- 2d-quater. MANAGER-URL-FROM-UPDATER (owner 2026-11-03 via Invardia; framework 8.9) -- THE MANAGER'S ADDRESS --------
    # pim.Settings 'ManagerUrl' was written only by the hosted Manager on its first SIGNED-IN request, so an install nobody had
    # opened yet reported no Manager address in its heartbeat (Invardia's back office showed none). The updater reads ARM on
    # every run: it records the address the same way (Resolve-PimUpdaterManagerUrl: empty -> written; platform FQDN -> the
    # custom hostname once; anything someone set -> kept). Written only on change; the heartbeat sends it. Never fails the update.
    try {
        if ($storeSeam -and (Get-Command Resolve-PimUpdaterManagerUrl -ErrorAction SilentlyContinue)) {
            $muApp = Get-PimAcaApp -SubscriptionId $sub -ResourceGroup $rg -Name $managerApp
            $muCur = "$(& $storeSeam 'get' 'ManagerUrl' $null)"
            $mu = Resolve-PimUpdaterManagerUrl -App $muApp -Current $muCur
            if ($mu.write) {
                & $storeSeam 'set' 'ManagerUrl' $mu.url | Out-Null
                Say "manager address: $($mu.url) stored ($($mu.reason))" 'Cyan'
            } else { Say "manager address: $(if ($mu.url) { $mu.url } else { '(none)' }) -- $($mu.reason)" 'DarkGray' }
        }
    } catch { Say "  manager address not recorded: $($_.Exception.Message)" 'Yellow' }
    # ---- 2d-quinquies. AI-CHAT-CONVERGE-1 (3.1.27) -- THE AI CHAT SETTINGS FROM THE VALUES THIS JOB IS GIVEN ----------------
    # The Support app is read-only on SQL at an install, so the AI chat settings reach an install HERE, written by the install's
    # own identity from what this job's configuration carries (set over the control plane): PIM_AICHAT_ENDPOINT +
    # PIM_AICHAT_DEPLOYMENT (+ PIM_AICHAT_APIVERSION, PIM_AICHAT_ENABLE). The product's own allow-list and input check decide;
    # pim.Settings 'AiChat' + the gate ai.chat (every other gate kept), audited with this job as the actor, read back
    # (engine/ai-chat/PIM-AiChat.ps1 Invoke-PimAiChatConverge). No value = nothing touched; a refused value = nothing written.
    # Never a key. Community (no engine/ai-chat): not run. Never fails the update.
    try {
        if (Get-Command Invoke-PimAiChatConverge -ErrorAction SilentlyContinue) {
            $acEnv = @{}; foreach ($ev in [Environment]::GetEnvironmentVariables().GetEnumerator()) { if ("$($ev.Key)" -match '^(?i)PIM_AICHAT_') { $acEnv["$($ev.Key)"] = "$($ev.Value)" } }
            $ac = Invoke-PimAiChatConverge -Environment $acEnv -Store $storeSeam
            foreach ($l in @($ac.lines)) { Say ("converge: " + $l.text) $(switch ($l.level) { 'changed' { 'Cyan' } 'warn' { 'Yellow' } default { 'DarkGray' } }) }
            if ("$($ac.state)" -in @('refused', 'partial')) { $cvWarnings += [int][math]::Max(1, [int]$ac.warnings) }
        }
    } catch { Say "  AI chat settings not converged: $($_.Exception.Message)" 'Yellow' }
    # ---- 2d-ter. CR5 item 5 (framework §12.11c item 5, PIM 100.149) -- THE DISPLAY NAMES PEOPLE READ ------------------------
    # "PIM Manager", never "PIM4EntraPS", at EXISTING installs too. OFF until the owner switches it on: pim.Settings
    # 'PIM_Update_RenameDisplayNames' (true), else this job's variable of the same name. Only objects that carry exactly the
    # name PIM gave them; kept: the mailbox address, mailNickname, the Exchange scope. A rename this identity may not do is
    # reported with the permission it needs. Read back, audited, never fails the update (engine/_shared/PIM-DisplayNameRename.ps1).
    try {
        $dnSet = $null; $dnSender = ''
        if ($storeSeam) {
            try { $dnSet = & $storeSeam 'get' 'PIM_Update_RenameDisplayNames' $null } catch { $dnSet = $null }
            try { $dnSender = "$(& $storeSeam 'get' 'MailSender' $null)".Trim() } catch { $dnSender = '' }
        }
        if (-not $dnSender) { $dnSender = "$($env:PIM_MailSender)".Trim() }
        $dnAudit = $null
        if ($storeSeam) { $dnAudit = { param($tgt, $before, $after) & $storeSeam 'audit' "displayname.$tgt" @{ action = 'install.displayname.rename'; before = $before; after = $after } | Out-Null } }
        $dn = Invoke-PimDisplayNameRenames -Enabled (Test-PimRenameDisplayNamesSwitch -Explicit $dnSet) -SenderMailbox $dnSender -Audit $dnAudit
        foreach ($l in @($dn.lines)) { Say ("  " + $l.text) $(switch ($l.level) { 'changed' { 'Cyan' } 'warn' { 'Yellow' } default { 'DarkGray' } }) }
        if ($dn.ran) {
            Say ("display names: $($dn.renamed) renamed, $($dn.current) already current, $(@($dn.cannot).Count) need a permission this identity does not hold") $(if (@($dn.cannot).Count) { 'Yellow' } elseif ($dn.renamed) { 'Cyan' } else { 'DarkGray' })
        }
    } catch { Say "  display names not checked: $($_.Exception.Message)" 'Yellow' }
    # ---- 2e. PIM 100.61 -- THE AS-BUILT JOB ON EXISTING ENVIRONMENTS (no manual Deploy-PimAsBuiltJob) ---------------------
    # Storage (Entra-only), container + 1-day rule, caj-pim-asbuilt on the Manager's image, and -- over this job's own SQL
    # connection, so a PRIVATE SQL server works too -- the view, the job's reader user and the install facts. What needs an
    # Owner (the job's write right, the support custom role) is reported, never failed. Never fails the update.
    try {
        $abSql = $null; $abSqlSkip = ''
        # SCHEMA-QUIESCE-818: the as-built view + procedure are DDL (CREATE OR ALTER). A run that waited for quiet and holds
        # the scheduled jobs goes on; any other run (ahead of its ring, or no hold) reads the executions ONCE and skips the
        # SQL part while a PIM job runs -- it is idempotent, the next update converges it.
        if ("$csSize".Trim() -and -not $script:PimSchemaQuiet) {
            $abQ = Invoke-PimUpdaterSchemaQuiesce -Cs "$csSize" -Once
            if (-not $abQ.go) { $abSqlSkip = "as-built: the view and the job's reader user were not converged this run -- $($abQ.line -replace '^schema quiesce: ', '')" }
        }
        if ("$csSize".Trim() -and -not $abSqlSkip) {
            $abCs = "$csSize"
            $abSql = {
                param($q, $prm)
                $c = New-PimSqlConnection -ConnectionString $abCs
                $c.Open()
                try {
                    $cmd = $c.CreateCommand(); $cmd.CommandText = $q; $cmd.CommandTimeout = 120
                    foreach ($k in @($prm.Keys)) { [void]$cmd.Parameters.AddWithValue("@$k", "$($prm[$k])") }
                    [void]$cmd.ExecuteNonQuery()
                } finally { $c.Close() }
            }
        }
        # Live 2026-10-11: no Graph here any more -- the job runs as the user-assigned identity id-pim-asbuilt, whose clientId
        # (= the database user's SID) this identity reads over ARM; the Graph app-id lookup was refused on every run.
        $ab = Invoke-PimAsBuiltConverge -SubscriptionId $sub -ResourceGroup $rg -ManagerApp $managerApp -Arm $armSeam -Sql $abSql -SqlSkipReason $abSqlSkip
        # The image the converge left caj-pim-asbuilt on THIS run: the job roll (2b) does not PATCH it again (a second write
        # seconds after the converge's was refused "HTTP 409 ContainerAppsJobOperationInProgress" -- NOT FULLY UPDATED).
        $script:PimAsBuiltJobImageThisRun = "$($ab.jobImage)".Trim()
        foreach ($l in @($ab.lines)) { Say ("converge: " + $l.text) $(switch ($l.level) { 'changed' { 'Cyan' } 'warn' { 'Yellow' } default { 'DarkGray' } }) }
        $abChanged = [int]$ab.changed; $abWarnings = [int]$ab.warnings
        $script:PimAsBuiltSetupState = Get-PimAsBuiltSetupState -Result $ab
    } catch { Say "  as-built converge skipped: $($_.Exception.Message)" 'Yellow'; $abWarnings = 1 }
    # FLEET-ASBUILT-REPORT: ONE summary, the as-built warnings counted in "to fix by hand" (a policy-denied store said "0" before)
    $fixByHand = $cvWarnings + $abWarnings
    Say ("converge ($When): $($cvChanged + $abChanged) changed, $fixByHand to fix by hand$(if ($abWarnings) { " (as-built: $abWarnings)" })") $(if ($fixByHand) { 'Yellow' } elseif ($cvChanged + $abChanged) { 'Cyan' } else { 'DarkGray' })
    # ---- 2e-bis. SECPACK-SQL-AUDIT (owner 2026-10-23 "SQL auditing at install") -- AN EXISTING INSTALL AUDITS ITS SQL TOO ----
    # The same converge the installer runs (engine/_shared/PIM-SqlAudit.ps1): auditing on, security events to this install's
    # workspace, 90 days. Contributor on the resource group is enough; a refusal is said, never fails the update.
    try {
        $saSrv = $(if ("$($env:PIM_SqlServer)".Trim()) { "$($env:PIM_SqlServer)".Trim() } else { "$($global:PIM_SqlServer)".Trim() })
        $sa = Invoke-PimSqlAuditConverge -SubscriptionId $sub -ResourceGroup $rg -SqlServer $saSrv -Arm $armSeam
        foreach ($l in @($sa.lines)) { Say ("converge: " + $l.text) $(switch ($l.level) { 'changed' { 'Cyan' } 'warn' { 'Yellow' } default { 'DarkGray' } }) }
    } catch { Say "  SQL auditing not checked: $($_.Exception.Message)" 'Yellow' }
    # ---- 2e-bis-bis. SQL-VA-BASELINE-1 (3.1.118): Defender's VA1258 / VA2108 / VA2129 name PIM's own members and signed procedures. The
    # members are asked NOW through the signed procedure (never a stored row); the baseline of a check is written only on an exact
    # match, audited first. Contributor on the resource group is enough. Never fails the update.
    try {
        if ("$csSize".Trim()) {
            $vaCs = "$csSize"
            $vaSrv = $(if ("$($env:PIM_SqlServer)".Trim()) { "$($env:PIM_SqlServer)".Trim() } else { "$($global:PIM_SqlServer)".Trim() })
            $vaDb = "$(Invoke-PimSqlScalar -ConnectionString $vaCs -Sql 'SELECT DB_NAME();')"
            $vaJob = 'ca-pim-dbinit'; try { $vaJob = Get-PimDbInitJobName -ManagerApp $managerApp -Record (Get-PimSqlSetting -ConnectionString $vaCs -Name 'InstallNames') } catch { $vaJob = 'ca-pim-dbinit' }
            $vaR = Invoke-PimSqlVaBaselineStep -SubscriptionId $sub -ResourceGroup $rg -SqlServer $vaSrv -SqlDatabase $vaDb -DbInitJob $vaJob -Arm $armSeam -Version "$($script:PimRunningVersion)" `
                -ReadLive { Invoke-PimSqlScalar -ConnectionString $vaCs -Sql (Get-PimSqlVaLiveCall) } `
                -Audit { param($rule, $after, $result) Write-PimSqlAuditEvent -ConnectionString $vaCs -Actor $selfJob -ActorSource 'update' -Action 'sql-va-baseline' -Target "$rule" -After $after -Result "$result" }
            foreach ($l in @($vaR.lines)) { Say ("converge: " + $l.text) $(switch ($l.level) { 'changed' { 'Cyan' } 'warn' { 'Yellow' } default { 'DarkGray' } }) }
        }
    } catch { Say "  SQL vulnerability baseline not checked: $($_.Exception.Message)" 'Yellow' }
    # ---- 2e-ter. OPEN-06 / NO-PERSON-DB-ADMIN (owner 2026-11-04) -- THE DATABASE JOB ON EVERY INSTALL, PUBLIC ONES TOO ------
    # The in-network database job (ca-pim-dbinit, manual trigger) with a DEDICATED identity (id-pim-dbinit; an existing job
    # keeps its own; the one id-pim-sql identity is reused; an identity an app carries is never chosen). Created ONLY when
    # missing, on the Manager's image; an existing job gets no write here (step 2b rolls its image). This step NEVER starts
    # the job -- a database change that needs an admin is started through it (the Support app is never a SQL admin). The identity's SQL admin group membership is
    # READ (never written). Warnings count in "to fix by hand". Never fails the update.
    try {
        $dbGraph = { param($p) Invoke-PimGraph -Path $p }
        $db = Invoke-PimDbInitJobConverge -SubscriptionId $sub -ResourceGroup $rg -ManagerApp $managerApp -Arm $armSeam -Graph $dbGraph
        $script:PimDbInitResult = $db
        foreach ($l in @($db.lines)) { Say ("converge: " + $l.text) $(switch ($l.level) { 'changed' { 'Cyan' } 'warn' { 'Yellow' } default { 'DarkGray' } }) }
        $fixByHand += [int]$db.warnings
        Say ("database job ($When): $($db.state) -- $($db.detail)") $(if ($db.state -eq 'ok') { 'DarkGray' } else { 'Yellow' })
        if ([int]$db.warnings) { Say ("converge ($When): $fixByHand to fix by hand in all (database job: $([int]$db.warnings))") 'Yellow' }
    } catch { Say "  db job converge skipped: $($_.Exception.Message)" 'Yellow' }
    # UPDATER-OLD-USER-OWNER-1 (3.1.97): the database job's settings no longer name the OLD updater user once this updater is in the
    # database as id-pim-updater and the old job is proven gone -- else a later run of that job would make it again, in db_owner
    try {
        if ("$csSize".Trim()) {
            $ouJob = 'ca-pim-dbinit'; try { $ouJob = Get-PimDbInitJobName -ManagerApp $managerApp -Record (Get-PimSqlSetting -ConnectionString $csSize -Name 'InstallNames') } catch { $ouJob = 'ca-pim-dbinit' }
            $ouArm = { param($m, $p, $b) if ($null -ne $b) { Invoke-PimArm -Method $m -Path $p -Body $b } else { Invoke-PimArm -Method $m -Path $p } }
            $ouGone = if ("$selfJob".Trim() -ieq 'ca-pim-update') { 'self' } else { 'unknown' }
            if ($ouGone -eq 'unknown') {
                try { $ouGone = $(if (& $ouArm 'GET' "/subscriptions/$sub/resourceGroups/$rg/providers/Microsoft.App/jobs/ca-pim-update?api-version=2025-01-01" $null) { 'there' } else { 'unknown' }) }
                catch { if ("$($_.Exception.Message)" -match '(?i)HTTP 404\b|ResourceNotFound') { $ouGone = 'gone' } }
            }
            $ou = Invoke-PimDbInitOldUpdaterPrune -Arm $ouArm -SubscriptionId $sub -ResourceGroup $rg -JobName $ouJob -SelfUser "$(Invoke-PimSqlScalar -ConnectionString $csSize -Sql 'SELECT USER_NAME();')" -OldJob $ouGone
            if ($ou.state -ne 'none') { Say "converge: $($ou.detail)" $(if ($ou.state -eq 'pruned') { 'Cyan' } else { 'Yellow' }) }
        }
        # every member of db_owner by name, in every full run's log (read by the support consent step of this run; reported, never removed)
        if ($scRun -and $scRun.record -and $scRun.record.PSObject.Properties['dbOwners']) {
            $ouOther = @($scRun.record.dbOwnersOther | Where-Object { $_ })
            Say "database: $(Format-PimSupportConsentOwners -Owners @($scRun.record.dbOwners) -Other $ouOther)" $(if ($ouOther.Count) { 'Yellow' } else { 'DarkGray' })
            if ($scRun.record.PSObject.Properties['rightsExtra'] -and @($scRun.record.rightsExtra | Where-Object { $_ }).Count) { Say "database: $(Format-PimSupportConsentExtra -Extra @($scRun.record.rightsExtra))" 'Yellow' }
        } else { Say 'database: the members of db_owner were not read in this run (no support access set up here, or its objects are older than this release)' 'DarkGray' }
    } catch { Say "  the old updater user in the database job's settings: not checked ($((("$($_.Exception.Message)") -split "`n")[0]))" 'Yellow' }
    # ---- 2e-quater. DBINIT-MEMBERSHIP -- THE DATABASE JOB IDENTITY IN THE SQL ADMIN GROUP, READ AND REPORTED ONLY -----------
    # SECURE-WEB-1 (Invardia / owner 2026-11-14, 3.1.26): the updater holds NO PIM-for-Groups write right any more
    # (PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup is tenant-wide). id-pim-dbinit is a PERMANENT DIRECT member, set
    # ONCE by setup or a recorded Support-app step; this step only READS it (Invoke-PimDbInitMembershipReport: never a
    # member add, never an assignment request, never a renewal) through ONE plain read -- the identity's memberOf
    # (GroupMember.Read.All + Application.Read.All; framework G5a, Invardia 2026-11-15: no PIM-for-Groups right at all) -- and
    # REPORTS "not a member" as drift (a converge line counted to fix by hand + the setup step 'db-job' = missing). The job gate (2f) is unchanged: the database
    # job is started only on a membership READ as true in this run (or an earlier proof when the read is refused).
    $dbm = $null; $dbProof = $null; $dbProofGroup = ''
    # the updater's OWN Graph permissions (owner 2026-11-05 "Grant updater the right"; ONE list: Get-PimUpdaterGraphAppRoles):
    # read from the roles in its own Graph token and REPORTED when one is missing -- setup / the Support app grants them, the
    # updater never grants itself.
    $ugMissing = @()
    try {
        $ugTok = "$(Get-PimRestToken -Resource 'graph')"
        $ug = Get-PimUpdaterGraphRoleCheck -Token $ugTok
        if ($ug.known -and @($ug.missing).Count) { $ugMissing = @($ug.missing); $fixByHand += 1; Say "updater permissions: $($ug.reason)" 'Yellow' }
        elseif ($ug.known) { Say "updater permissions: $($ug.reason)" 'DarkGray' }
        else { Say "updater permissions: not checked ($($ug.reason))" 'DarkGray' }
    } catch { Say "  updater permissions not checked: $($_.Exception.Message)" 'DarkGray' }
    try {
        if ($db -and [bool]$db.present -and "$($db.identityPrincipalId)".Trim() -and $db.adminIsGroup -ne $false) {
            $dmSrv = $(if ("$($env:PIM_SqlServer)".Trim()) { "$($env:PIM_SqlServer)".Trim() } else { "$($global:PIM_SqlServer)".Trim() })
            $dmAdm = Get-PimDbInitAdminGroup -Arm $armSeam -ResourceGroupId "/subscriptions/$sub/resourceGroups/$rg" -SqlServer $dmSrv
            if ($dmAdm.isGroup -eq $false) { Say "database job identity: $($dmAdm.reason) -- no group membership to read" 'Yellow' }
            elseif (-not $dmAdm.groupId) { Say "database job identity: the SQL admin group is not known ($($dmAdm.reason)) -- nothing written" 'Yellow' }
            else {
                $dmGraph = { param($m, $p, $b) if ($null -ne $b) { Invoke-PimGraph -Method $m -Path $p -Body $b } else { Invoke-PimGraph -Method $m -Path $p } }
                $dbm = Invoke-PimDbInitMembershipReport -Graph $dmGraph -GroupId $dmAdm.groupId -GroupName $dmAdm.name -PrincipalId "$($db.identityPrincipalId)" -IdentityName "$($db.identityName)"
                foreach ($l in @($dbm.lines)) { Say ("converge: " + $l.text) $(switch ($l.level) { 'changed' { 'Cyan' } 'warn' { 'Yellow' } default { 'DarkGray' } }) }
                $fixByHand += [int]$dbm.warnings
                # the READ-BACK is the fact the heartbeat reports (a hand-read or an earlier run's proof is replaced by it)
                if ($dbm.readBack) { $db.inAdminGroup = $true; $db.adminIsGroup = $true; $db.membershipReason = "read back by the update: $($dbm.reason)" }
                elseif ($dbm.member -eq $false) { $db.inAdminGroup = $false; $db.adminIsGroup = $true; $db.membershipReason = "$($dbm.reason)" }
                elseif ($db.inAdminGroup -ne $true) {
                    # 3.0.48 (C): NOT READABLE (memberOf and the PIM assignments refused) = unknown, never missing -- right after a
                    # grant the updater's managed-identity token does not carry its new Graph roles yet (token cache, up to ~24 h)
                    $db.inAdminGroup = $null; $db.adminIsGroup = $true
                    $dmLag = @(@($ugMissing) | Where-Object { "$_".Trim() -and "$_" -ne 'Application.ReadWrite.OwnedBy' }); if (-not $dmLag.Count) { $dmLag = @(@($dbm.missing) | Where-Object { "$_".Trim() }) }
                    $db.membershipReason = $(if ($dmLag.Count) { "the updater's Graph token does not carry $($dmLag -join ', ') yet; it refreshes within 24 h" } else { "not readable: $($dbm.reason)" })
                }
                # 3.0.48 (D): a READ-BACK is stored as the proof a later run falls back on when its read is refused (pim.Settings)
                $dbProofNew = New-PimDbInitMembershipProof -Membership $dbm -PrincipalId "$($db.identityPrincipalId)" -GroupId "$($dmAdm.groupId)"
                if ($dbProofNew -and "$csSize".Trim()) {
                    try { Set-PimSqlSetting -ConnectionString $csSize -Name (Get-PimDbInitProofSetting) -ValueJson (ConvertTo-Json -Compress -InputObject $dbProofNew) }
                    catch { Say "  database job identity: the read-back could not be stored as a proof ($($_.Exception.Message))" 'DarkGray' }
                } elseif (-not $dbm.readBack -and $dbm.member -ne $false) {
                    if ("$csSize".Trim()) { try { $dbProof = Get-PimDbInitStoredProof (Get-PimSqlSetting -ConnectionString $csSize -Name (Get-PimDbInitProofSetting)) } catch { $dbProof = $null } }
                    $dbProofGroup = "$($dmAdm.groupId)"
                }
                # framework 4.5 G3a: a FRESH add is recorded (when + who + which group) -- for up to 24 h the identity's token can
                # keep the old group claims, so a job that signs in as it is 'waiting for the token to refresh', not failed. A
                # membership that already existed records nothing (it is never 'waiting').
                if ("$($dbm.addedUtc)".Trim() -and "$csSize".Trim()) {
                    try {
                        Set-PimSqlSetting -ConnectionString $csSize -Name (Get-PimDbInitAddedSetting) -ValueJson (ConvertTo-Json -Compress -InputObject ([ordered]@{ addedUtc = "$($dbm.addedUtc)"; identity = "$($db.identityName)"; principalId = "$($db.identityPrincipalId)"; group = "$($dmAdm.name)"; via = "$($dbm.via)" }))
                        Say "database job identity: fresh membership recorded ($($dbm.addedUtc)) -- its token may keep the old group claims up to $(Get-PimDbInitTokenWaitHours) h" 'DarkGray'
                    } catch { Say "  database job identity: the fresh membership could not be recorded ($($_.Exception.Message))" 'Yellow' }
                }
                $dmNote = "$($dbm.note)"
                if ($ugMissing.Count) { $dmNote = (@($dmNote, "the updater is missing Graph $($ugMissing -join ', ')") | Where-Object { "$_".Trim() }) -join '; ' }
                $db | Add-Member -NotePropertyName membershipNote -NotePropertyValue $dmNote -Force
                $dmS = Get-PimDbInitSetupState -Result $db; $db.state = $dmS.dbJob; $db.detail = $dmS.dbJobDetail
                $script:PimDbInitResult = $db
                Say ("database job identity ($When): $(if ($dbm.ok) { 'member, read back' } else { 'NOT read back as a member -- the database job is not started on it' })$(if ($dbm.note) { " -- $($dbm.note)" })$(if (@($dbm.missing).Count) { " -- the updater's identity is missing: $(@($dbm.missing) -join '; ')" })") $(if ($dbm.ok -and -not $dbm.renewFailed) { 'DarkGray' } else { 'Yellow' })
            }
        }
    } catch { Say "  database job identity membership not checked: $($_.Exception.Message)" 'Yellow' }
    # SQL-ADMIN-GROUP-REUSED-1: who besides PIM's own identities is a member or an owner of the SQL admin group -- named with the one
    # step that repairs it, never removed. With the rights the updater has; what it cannot read is said as "not known".
    try {
        $sgSrv = $(if ("$($env:PIM_SqlServer)".Trim()) { "$($env:PIM_SqlServer)".Trim() } else { "$($global:PIM_SqlServer)".Trim() })
        if ($sgSrv) {
            $sgAdm = Get-PimDbInitAdminGroup -Arm $armSeam -ResourceGroupId "/subscriptions/$sub/resourceGroups/$rg" -SqlServer $sgSrv
            if ($sgAdm.isGroup -ne $false -and $sgAdm.groupId) {
                $sgGraph = { param($m, $p, $b) Invoke-PimGraph -Method $m -Path $p }
                # only what carries one of the installation's own names counts as PIM's own; anything else in the group is named, never removed
                $sgNm = $null; if ("$csSize".Trim()) { try { $sgNm = Get-PimSqlSetting -ConnectionString $csSize -Name 'InstallNames' } catch { $sgNm = $null } }
                $sgOwn = @(Get-PimInstallOwnNames -Record $sgNm -Also @("$managerApp", "$tickJob", "$selfJob"))
                $sgR = Invoke-PimSqlAdminGroupPeopleReport -Graph $sgGraph -Arm $armSeam -ResourceGroupId "/subscriptions/$sub/resourceGroups/$rg" -GroupId $sgAdm.groupId -GroupName $sgAdm.name -OwnNames $sgOwn `
                           -KnownIds @("$($db.identityPrincipalId)") -ProofId $(if ($dbm -and $dbm.member -eq $true) { "$($db.identityPrincipalId)" } else { '' })
                # In full once for every change, then one short line. A setting that cannot be read or written means: in full.
                $sgWas = $null; if ("$csSize".Trim()) { try { $sgWas = Get-PimSqlSetting -ConnectionString $csSize -Name (Get-PimSqlAdminPeopleSaidSetting) } catch { $sgWas = $null } }
                $sgL = Get-PimSqlAdminPeopleLines -Report $sgR -Stored $sgWas
                foreach ($l in @($sgL.lines)) { Say ("converge: " + $l.text) $(if ($l.level -eq 'warn') { 'Yellow' } else { 'DarkGray' }) }
                if ($sgL.save -and "$csSize".Trim()) { try { [void](Set-PimSqlSetting -ConnectionString $csSize -Name (Get-PimSqlAdminPeopleSaidSetting) -ValueJson $sgL.save) } catch { Say "  the next update names them in full again: $((("$($_.Exception.Message)") -split "`n")[0])" 'DarkGray' } }
                $fixByHand += [int]$sgR.warnings
            } elseif ($sgAdm.isGroup -ne $false) { Say "converge: SQL admin group: its members and owners are not known ($($sgAdm.reason))" 'Yellow' }
        }
    } catch { Say "converge: SQL admin group: its members and owners are not known ($((("$($_.Exception.Message)") -split "`n")[0]))" 'Yellow' }
    # ---- 2e-quinquies. G3A-COPY-LEFTOVER (PIM 100.156 B, framework 12.23 P5; Invardia 2026-11-07) -- THE PULL JOB'S OWN USER ----
    # A managed-tenant pull job deployed before 100.156 B signs in to SQL as its managed identity with NO database user of its
    # own (it reaches the store only through the SQL admin group). Its own user -- the access catalog's downlink roles, from
    # its app id as SID -- is created THROUGH the signed access procedure (the as-built reader's path) and READ BACK
    # (engine/_shared/PIM-DownlinkSqlUser.ps1). Users / role membership / grants only: the 'grants' kind, safe beside a
    # running PIM job (SCHEMA-QUIESCE-818). The admin group membership is READ and REPORTED (run record setupFacts
    # downlinkDbUser / downlinkInAdminGroup), NEVER removed here -- a support step removes it after one pull ran green on
    # its own user. No pull job = one ARM list read, nothing else. Never fails the update.
    try {
        $dlQ = $null; $dlX = $null; $dlS = $null; $dlSkip = ''
        if ("$csSize".Trim()) {
            $dlCs = "$csSize"
            $dlQ = { param($q) Invoke-PimSqlQuery -ConnectionString $dlCs -Sql $q }
            $dlX = { param($q) [void](Invoke-PimSqlNonQuery -ConnectionString $dlCs -Sql $q) }
            $dlS = { param($q) Invoke-PimSqlScalar -ConnectionString $dlCs -Sql $q }
        } else { $dlSkip = 'no store connection in this run' }
        $dlSrv = $(if ("$($env:PIM_SqlServer)".Trim()) { "$($env:PIM_SqlServer)".Trim() } else { "$($global:PIM_SqlServer)".Trim() })
        $dlG = { param($p) Invoke-PimGraph -Path $p }
        $dlu = Invoke-PimDownlinkSqlUserConverge -SubscriptionId $sub -ResourceGroup $rg -Arm $armSeam -Graph $dlG -Query $dlQ -Exec $dlX -Scalar $dlS -SqlServer $dlSrv -SqlSkipReason $dlSkip
        foreach ($l in @($dlu.lines)) { Say ("converge: " + $l.text) $(switch ($l.level) { 'changed' { 'Cyan' } 'warn' { 'Yellow' } default { 'DarkGray' } }) }
        $fixByHand += [int]$dlu.warnings
        if ("$($dlu.state)" -ne 'n/a') { Say ("pull job database user ($When): $($dlu.state) -- $($dlu.detail)") $(if ($dlu.state -eq 'ok') { 'DarkGray' } else { 'Yellow' }) }
    } catch { Say "  pull job database user not checked: $($_.Exception.Message)" 'Yellow' }
    # ---- 2e-sexies. WAKE-1 (3.1.26, framework SECURE-WEB-1 point 1) -- THE WAKE QUEUE + THE WAKE JOB ON EXISTING INSTALLS -----
    # The queue 'pim-wake' in the install's storage account and the event-triggered job caj-pim-wake (the engine's image, as the
    # engine identity -- written with its image here, so the job roll 2b finds it current), created / converged with this job's
    # Contributor on the resource group. The ROLE grants on the queue are setup's / the Support app's (Deploy-PimWakeJob.ps1):
    # a missing one is REPORTED, never granted here. pim.Settings 'WakeQueue' (what the Manager sends to) is recorded once the
    # queue and the job are in place. Never fails the update.
    try {
        if (Get-Command Invoke-PimWakeConverge -ErrorAction SilentlyContinue) {
            $wkAb = ''; try { $wkAb = Get-PimInstallName -Role asbuilt } catch { $wkAb = 'caj-pim-asbuilt' }
            # CUSTOMER-TRUST-LAYER-1 fix round 1: a customer CA layer the wake job carries rides into its rewrite (or it is not written)
            $wkCtArm = $armSeam; $wkCtSub = "$sub"; $wkCtRg = "$rg"   # own names: the block runs below the converge, whose variables would win over $sub / $rg
            $wkCarry = $(if (Get-Command Add-PimCtLayerToResource -ErrorAction SilentlyContinue) { { param($n, $r) Add-PimCtLayerToResource -Arm $wkCtArm -SubscriptionId $wkCtSub -ResourceGroup $wkCtRg -Name $n -Resource $r -VaultName "$($env:PIM_KeyVaultName)".Trim() } } else { $null })
            $wk = Invoke-PimWakeConverge -SubscriptionId $sub -ResourceGroup $rg -EngineJob $tickJob -ManagerApp $managerApp -AsBuiltJob $wkAb -Arm $armSeam -Store $storeSeam -BeforeWrite $wkCarry
            foreach ($l in @($wk.lines)) { Say ("converge: " + $l.text) $(switch ($l.level) { 'changed' { 'Cyan' } 'warn' { 'Yellow' } default { 'DarkGray' } }) }
            $fixByHand += [int]$wk.warnings
            Say ("wake ($When): job $($wk.state), rights on the queue $($wk.rights)$(if ($wk.state -ne 'ok' -or $wk.rights -ne 'ok') { ' -- Commit / Run now wait for the next scheduled start until it is ok' })") $(if ($wk.state -eq 'ok' -and $wk.rights -eq 'ok') { 'DarkGray' } else { 'Yellow' })
        }
    } catch { Say "  wake queue / job not converged: $($_.Exception.Message)" 'Yellow' }
    # ---- 2e-septies. PRIVATE-SUPPORT-READ-1 v4 (owner decision 15f4b90b) -- THE SUPPORT READ PATH ON EXISTING INSTALLS -----
    # The queue 'pim-support-query', the identity id-pim-support-read and the event-triggered job caj-pim-support-query, made with
    # this job's Contributor on the resource group (setup AND update, framework point 1). The ROLE grants (the identity's queue +
    # AcrPull rights, the Support app's Message Sender) are setup's / Grant-PimSupportAccess's: a missing one is REPORTED, never
    # granted here (and never counted as a fix by hand -- the support read is off until they are given). Then: the read
    # identity's object id REGISTERED with Invardia (v3 point 13; again whenever the identity is re-made), and the database job
    # asked to deploy the read schema on its next full run (PIM_DBINIT_SUPPORT_READ). Nothing here opens the network.
    # SUPPORT-READ-DEPLOY-EXISTING-1 (3.1.93): the body is Invoke-PimUpdaterSupportQueryConverge (top of this file) -- the 15-minute
    # check runs the same converge at most once an hour when the job is missing and the rights read ok. The path's state goes to
    # pim.Settings SupportQueryPath (heartbeat Update.supportQuery: present | waiting-grant | off; never 'ok' for a path not deployed).
    try {
        if (Get-Command Invoke-PimSupportQueryConverge -ErrorAction SilentlyContinue) {
            $sqLevel = Get-PimUpdaterSupportLevel -Cs "$csSize"
            $sqC = Invoke-PimUpdaterSupportQueryConverge -When $When -armSeam $armSeam -csSize "$csSize"
            if ($sqC -and "$csSize".Trim() -and (Get-Command Get-PimSupportQueryPathState -ErrorAction SilentlyContinue)) {
                # the job made = present; not made = the rights READ (the converge stops before them when the job is refused)
                $sqRd = $null
                if ("$($sqC.state)" -ne 'ok') { $sqRd = Get-PimSupportQueryReadiness -SubscriptionId $sub -ResourceGroup $rg -EngineJob $tickJob -AsBuiltJob $(try { Get-PimInstallName -Role asbuilt } catch { 'caj-pim-asbuilt' }) -Arm $armSeam }
                $sqWarn = @(@($sqC.lines) | Where-Object { $_ -and "$($_.level)" -eq 'warn' } | ForEach-Object { "$($_.text)" }) | Select-Object -First 1
                $sqPs = $(if ("$($sqC.state)" -eq 'ok') { Get-PimSupportQueryPathState -Job 'present' -Rights "$($sqC.rights)" -SupportLevel $sqLevel -Missing @(@($sqC.lines) | Where-Object { "$($_.level)" -eq 'warn' -and "$($_.text)" -match 'MISSING' } | ForEach-Object { if ("$($_.text)" -match "has no '([^']+)' on (\S+)") { "$($Matches[1]) on $($Matches[2])" } }) }
                           else { Get-PimSupportQueryPathState -Job "$($sqRd.job)" -Rights "$($sqRd.rights)" -SupportLevel $sqLevel -Missing @($sqRd.missing) -Detail "the converge did not make caj-pim-support-query: $sqWarn" })
                $sqNow = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
                Save-PimUpdaterSupportQueryPath -Cs "$csSize" -When $When -Record ([pscustomobject][ordered]@{ job = "$($sqPs.job)"; reason = "$($sqPs.reason)"; checkedUtc = $sqNow; attemptUtc = $sqNow })
            }
        }
    } catch { Say "  support query path not converged: $($_.Exception.Message)" 'DarkGray' }
    # ---- 2e-secupdate. SEC-PATCH-PIPELINE-1 (3.1.70) -- THE SEPARATE IMAGE-ONLY SECURITY JOB -----------------------------------
    # ⛔ SUPERSEDED (owner 2026-11-27: "it must run in azure" / "no local scripts or jobs"): "ONLY WHEN SWITCHED ON -- not on (the
    # default) = nothing is written".
    # ⛔ SUPERSEDED 2026-11-27 (SEC-PATCH-PIPELINE-1 pt 8, owner via Invardia: "and dont run except when needed"): "3.1.72 K5: ON BY
    # DEFAULT -- caj-pim-secupdate is created / converged HERE at every install; only pim.Settings 'SecUpdateJob' = { enabled:
    # false } turns it off".
    # NOW: NO separate job. A security (image-only) release is applied by THIS updater: its 15-minute quick check (POST /head)
    # runs the update in that slot when the head names an image-only release of the running build (IMAGE-30MIN-1), and the
    # update takes the image-only path (Get-PimImageOnlyUpdateDecision: no schema step, no quiesce). caj-pim-secupdate is never
    # created; one that exists is only said (Invoke-PimSecUpdateConverge), it stays. Never fails the update.
    if (Get-Command Invoke-PimUpdaterSecUpdateRemoval -ErrorAction SilentlyContinue) { $fixByHand += [int](Invoke-PimUpdaterSecUpdateRemoval) }
    # ---- 2f. framework 12.23 P8 EXCEPTION (owner 2026-10-18) -- A PRIVATE-SQL INSTALL NEVER CUT OVER MOVES BY ITSELF -----------
    # The Support app has no route to a private database. This updater reads (as dbo, still in the SQL admin group), decides
    # (run 1, later run 2) and STARTS the in-network admin job; the job does the admin SQL and reads it back. No admin SQL
    # here (Test-PimSqlAccess L4). Public SQL: nothing (the Support-app cut-over). Never fails the update.
    try {
        # OPEN-06: a database job on its OWN new identity (id-pim-dbinit) whose SQL admin group membership is not READ as
        # true cannot run the admin cut-over -- it is not started on it (before OPEN-06 such an install had no job at all,
        # and this step did nothing either). A job with its existing identity (e.g. id-pim-sql) is unchanged.
        # DBINIT-MEMBERSHIP (framework 4.5 point 5 (c)): for the dedicated identity the membership must be READ BACK by step
        # 2e-quater of THIS run (Get-PimDbInitJobStartGate). 3.0.48 (D): when that read was REFUSED (not 'not a member'), an
        # EARLIER proof opens it -- the stored read-back of a prior run, else the database job's last successful run (3.0.46
        # proof-by-run). Known absent, or never proven + unreadable = not started.
        if ($db -and [bool]$db.dedicated -and $null -eq $dbProof -and -not ($dbm -and ($dbm.readBack -or $dbm.member -eq $false)) -and "$($db.jobName)".Trim()) {
            $dbProof = Get-PimDbInitJobRunProof -Arm $armSeam -JobPath "/subscriptions/$sub/resourceGroups/$rg/providers/Microsoft.App/jobs/$($db.jobName)" -PrincipalId "$($db.identityPrincipalId)"
        }
        $dbGate = if ($db -and [bool]$db.dedicated) { Get-PimDbInitJobStartGate -Membership $dbm -Proof $dbProof -PrincipalId "$($db.identityPrincipalId)" -GroupId $dbProofGroup } else { $null }
        # framework 4.5 G3a: added in THIS run -> the identity's token still carries the old group claims; not started now
        if ($dbGate -and $dbGate.start -and "$($dbm.addedUtc)".Trim()) { $dbGate = @{ start = $false; reason = (Get-PimDbInitTokenWait -AddedUtc "$($dbm.addedUtc)").reason + ' -- the cut-over waits for a later run' } }
        # SCHEMA-QUIESCE-818 (3.0.51, found by the DBINIT-STEP-FILTER build): the cut-over starts the FULL database job (schema,
        # access run 1 / run 2). A run that waited for quiet and holds the scheduled jobs goes on; any other run reads the
        # executions ONCE first and does not start the job while a PIM job runs -- the next update starts it.
        $coQ = $null
        if (-not ($dbGate -and -not $dbGate.start) -and "$csSize".Trim() -and -not $script:PimSchemaQuiet) { $coQ = Invoke-PimUpdaterSchemaQuiesce -Cs "$csSize" -Once }
        if ($dbGate -and -not $dbGate.start) {
            Say "database access cut-over: not started -- $($dbGate.reason)" 'DarkGray'
        } elseif ($coQ -and -not $coQ.go) {
            Say "database access cut-over: not started -- $($coQ.line -replace '^schema quiesce: ', '') -- the cut-over waits for a later run" 'DarkGray'
        } elseif ("$csSize".Trim()) {
            $coCs = "$csSize"
            $coApp = "$((Get-PimJwtPrincipal -Token $global:PIM_SqlAccessToken).appid)".Trim()
            $co = Invoke-PimSqlAccessCutoverStep -SubscriptionId $sub -ResourceGroup $rg -SqlServer "$($global:PIM_SqlServer)" -ConnectionString $coCs `
                      -Query { param($cs, $sql) Invoke-PimSqlQuery -ConnectionString $cs -Sql $sql } -UpdaterJob $selfJob -UpdaterAppId $coApp -Arm $armSeam
            foreach ($l in @($co.lines)) { Say "  database access cut-over: $l" 'DarkGray' }
            Say ("database access cut-over: $($co.step) -- $($co.reason)$(if ($co.started) { " -> $($co.status)" })") $(if ($co.started -and "$($co.status)" -ne 'Succeeded') { 'Yellow' } elseif ($co.started) { 'Cyan' } else { 'DarkGray' })
        }
    } catch { Say "  database access cut-over not checked: $($_.Exception.Message)" 'Yellow' }
    # ---- 2f-bis. APP-REG-OWNER (framework SECAUDIT-1a item 2, Invardia ruling 2026-11-07) -- THE UPDATER OWNS PIM'S APP -----
    # REGISTRATIONS. Per product registration present (engine/_shared/PIM-AppRegOwner.ps1: "PIM Manager" -- the sign-in client id
    # this install recorded first --, "PIM Manager Engine", "PIM Activator", "PIM Manager Deploy", "PIM access request API";
    # never any other): READ whether this updater's identity is an owner and REPORT it (setupFacts appRegOwner). Where it IS and
    # its token carries Application.ReadWrite.OwnedBy, it proves the ownership ONCE by a harmless PATCH it reads back (the notes
    # set to the marker -- only empty or marker notes; a customer's text is never overwritten) and records the proof
    # (pim.Settings AppRegOwnerProof; setupFacts appRegOwnerProof). It NEVER adds itself as an owner, never grants itself a
    # role, never removes an owner: recorded Support-app steps do (tools/setup/_PimAppRegOwner.ps1). Never fails the update.
    $aoR = $null
    try {
        $aoMe = "$((Get-PimJwtPrincipal -Token $ugTok).oid)".Trim()
        $aoFacts = Resolve-PimAppRegOwnerInstallFacts -Arm $armSeam -SubscriptionId $sub -ResourceGroup $rg -ManagerApp $managerApp -TickJob $tickJob -UpdateJob $selfJob
        if (-not (Test-PimAppRegOwnerGuid $aoMe)) { $aoMe = "$($aoFacts.updaterObjectId)" }
        $aoHolds = $null; if ($ug -and $ug.known) { $aoHolds = [bool](@($ug.held) -contains (Get-PimAppRegOwnerOwnedByRole)) }
        $aoStored = $null
        if ("$csSize".Trim()) { try { $aoStored = Get-PimSqlSetting -ConnectionString $csSize -Name (Get-PimAppRegOwnerProofSetting) } catch { $aoStored = $null } }
        $aoGraph = { param($Method, $Path, $Body) if ($null -ne $Body) { Invoke-PimGraph -Method $Method -Path $Path -Body $Body } else { Invoke-PimGraph -Method $Method -Path $Path } }
        # Invardia 2026-11-07 (option 1): a COMMUNITY install's updater owns only its own sign-in registration, never a Pro one sharing the tenant
        $aoRoles = @(Get-PimAppRegOwnerInstallRoles -Edition (Get-PimAppRegOwnerUpdaterEdition -Source "$($env:PIM_UPDATE_SOURCE)" -SourceUrl "$($env:PIM_UPDATE_SOURCE_URL)"))
        $aoR = Invoke-PimAppRegOwnerUpdaterCheck -Graph $aoGraph -UpdaterObjectId $aoMe -HoldsOwnedBy $aoHolds -Recorded $aoFacts.recorded -StoredProof $aoStored -Roles $aoRoles
        foreach ($l in @($aoR.lines)) { Say ("converge: " + $l.text) $(switch ($l.level) { 'changed' { 'Cyan' } 'warn' { 'Yellow' } default { 'DarkGray' } }) }
        if ($aoR.proofChanged -and "$csSize".Trim()) {
            try { Set-PimSqlSetting -ConnectionString $csSize -Name (Get-PimAppRegOwnerProofSetting) -ValueJson (ConvertTo-Json -Compress -Depth 6 -InputObject $aoR.proof) }
            catch { Say "  app registration owner: the proof could not be stored ($($_.Exception.Message)) -- the next run proves it again" 'Yellow'; $aoR.proofState = 'pending'; $aoR.proofDetail = "the proof could not be stored this run; $($aoR.proofDetail)" }
        }
        $fixByHand += [int]$aoR.warnings
        if ("$($aoR.state)" -ne 'n/a') { Say ("app registration owner ($When): $($aoR.state), proof $($aoR.proofState) -- $($aoR.detail)") $(if ($aoR.state -eq 'ok' -and $aoR.proofState -eq 'ok') { 'DarkGray' } else { 'Yellow' }) }
    } catch { Say "  app registration owner not checked: $($_.Exception.Message)" 'Yellow' }
    # ---- 2f-ter. SEC-10 (framework 4 "secrets in Key Vault only"; Invardia decision 2026-11-11) -- THE SECRETS INTO THE VAULT ----
    # The install's own updater (id-pim-updater) moves every Container Apps secret that is not a Key Vault reference, and every
    # plain setting holding a secret, into the install's own vault and switches the app / job to a Key Vault reference: ONE app /
    # job at a time, the vault value read back by SHA-256, a job only between its runs (never its own: that change applies to its
    # next execution), the switch read back, the previous definitions put back on a failed read-back
    # (engine/_shared/PIM-SecretsToKeyVault.ps1 Invoke-PimSkvUpdaterStep). It WRITES secrets and definitions only -- it never
    # assigns a role (P9): its own Key Vault Secrets Officer and the readers' Key Vault Secrets User come from the Support app
    # (Move-PimSecretsToKeyVault.ps1 -GrantOnly); without them it moves nothing and says so (setupFacts secretsToKeyVault =
    # missing, how support-app). PIM_UPDATE_SECRETS_TO_KV=0 on this job switches it off (ON by default). Never fails the update.
    $script:PimSkvResult = $null
    try {
        $skvKv = { param($m, $u, $b)
            if ("$m".ToUpperInvariant() -eq 'PUT') { Invoke-PimRest -Method PUT -Url $u -Body $b -Resource 'https://vault.azure.net' -MaxRetry 2 }
            # SECRETS-WRITE relay name move (step 2f-ter-ter): PATCH = a secret version's attributes (disable); never a DELETE
            elseif ("$m".ToUpperInvariant() -eq 'PATCH') { Invoke-PimRest -Method PATCH -Url $u -Body $b -Resource 'https://vault.azure.net' -MaxRetry 2 }
            else { Invoke-PimRest -Method GET -Url $u -Resource 'https://vault.azure.net' -MaxRetry 2 } }
        $script:PimSkvResult = Invoke-PimSkvUpdaterStep -Arm $armSeam -Kv $skvKv -SubscriptionId $sub -ResourceGroup $rg -SelfJob "$selfJob" `
                                   -TenantId (Get-PimUpdaterTenantIdOnce -SubscriptionId $sub) -Switch "$($env:PIM_UPDATE_SECRETS_TO_KV)"
        foreach ($l in @($script:PimSkvResult.lines)) { Say ("secrets to Key Vault: " + $l.text) $(switch ($l.level) { 'changed' { 'Cyan' } 'warn' { 'Yellow' } default { 'DarkGray' } }) }
        foreach ($rb in @($script:PimSkvResult.rollback)) { Say ("secrets to Key Vault: rollback record (no values) " + ($rb | ConvertTo-Json -Depth 6 -Compress)) 'DarkGray' }
    } catch { Say "  secrets to Key Vault not checked: $($_.Exception.Message)" 'Yellow' }
    # ---- 2f-ter-bis. SECRETS-WRITE (framework 12.25 / SEC-10, decision Q2 a) -- THE SEALED HAND-OVER ----------------------
    # A person never writes Key Vault: Set-PimSmtpRelayPassword.ps1 -SqlServerFqdn seals the value to this install's public
    # key and leaves ONLY the sealed copy in pim.Settings 'SecretHandoverPending'. Here this job (the only writer of the
    # install's secrets, its Key Vault Secrets Officer from the Support app) keeps the install's hand-over key (private part a
    # secret in the install's own vault, public part published to pim.Settings), opens a waiting copy, refuses a changed /
    # foreign one, writes the secret, reads it back (the old value put back on a failed read-back), deletes the sealed copy and
    # records 'SecretHandoverResult' (names only). It never assigns a role (P9): the engine's read right is REPORTED.
    # Values never reach a log line (engine/_shared/PIM-SecretHandover.ps1 Invoke-PimShoUpdaterStep). Never fails the update.
    $script:PimShoResult = $null
    try {
        if ("$csSize".Trim()) {
            $shoInst = Read-PimSkvInstall -Arm $armSeam -SubscriptionId $sub -ResourceGroup $rg
            $shoVault = Get-PimSkvVaultChoice -Vaults @($shoInst.vaults) -ByMarks   # BUG-SKV-TWO-VAULTS-1
            if ($shoVault.ok) {
                $shoCs = "$csSize"
                $shoGet = { param($n) Get-PimSqlSettingRaw -ConnectionString $shoCs -Name $n }
                $shoSet = { param($n, $j) Set-PimSqlSetting -ConnectionString $shoCs -Name $n -ValueJson $j }
                $shoDel = { param($n, $raw) Invoke-PimSqlNonQuery -ConnectionString $shoCs -Sql 'DELETE FROM pim.Settings WHERE Name=@n AND CAST(ValueJson AS varbinary(max)) = CAST(@v AS varbinary(max))' -Parameters @{ n = $n; v = $raw } }
                $shoVid = "$($shoVault.id)"
                $shoRead = { param($oid, $secName) Test-PimShoReaderHolds -Assignments @(Read-PimSkvVaultAssignments -Arm $armSeam -Scope "$shoVid/secrets/$secName") -PrincipalId $oid }
                # ---- 2f-ter-ter. SECRETS-WRITE (Invardia 2026-12-11, 3.1.89): a CUSTOM-named relay secret moved ONCE to the
                # declared name (copy through the guard + read back, the engine's read right confirmed, the relay setting
                # repointed + read back, the old secret DISABLED -- never deleted; one audit row, names only). Before the
                # hand-over below, so a waiting hand-over lands on the declared name. Reported as setup step relay-secret-name.
                $script:PimRelayMoveResult = $null
                try {
                    $rmEngine = @(@($shoInst.jobs) + @($shoInst.apps) | Where-Object { $_ } | ForEach-Object { Get-PimSkvResourceIdentity -Resource $_ } |
                                  Where-Object { $_.role -eq 'engine' -and "$($_.principalId)".Trim() } | ForEach-Object { "$($_.principalId)".Trim().ToLowerInvariant() } | Select-Object -Unique)
                    $rmReader = { param($secName) if (-not $rmEngine.Count) { return $null }; foreach ($oid in $rmEngine) { if (-not (& $shoRead $oid $secName)) { return $false } }; return $true }
                    $rmAudit = { param($a, $t, $af, $r) Write-PimSqlAuditEvent -ConnectionString $shoCs -Actor $selfJob -ActorSource 'update' -Action $a -Target $t -After $af -Result $r }
                    $script:PimRelayMoveResult = Invoke-PimShoRelayNameMove -Kv $skvKv -GetSetting $shoGet -SetSetting $shoSet -VaultName $shoVault.name -VaultUri $shoVault.uri -ReaderCheck $rmReader -Audit $rmAudit
                    foreach ($l in @($script:PimRelayMoveResult.lines)) { Say ("converge: " + $l.text) $(switch ($l.level) { 'changed' { 'Cyan' } 'warn' { 'Yellow' } default { 'DarkGray' } }) }
                } catch { Say "  relay-secret-name: not checked ($($_.Exception.Message)) -- nothing changed" 'Yellow' }
                $script:PimShoResult = Invoke-PimShoUpdaterStep -Kv $skvKv -GetSetting $shoGet -SetSetting $shoSet -RemoveSettingIf $shoDel -VaultName $shoVault.name -VaultUri $shoVault.uri -ReaderCheck $shoRead `
                                           -GrantCommand (Get-PimSkvGrantCommand -TenantId (Get-PimUpdaterTenantIdOnce -SubscriptionId $sub) -SubscriptionId $sub -ResourceGroup $rg)
                foreach ($l in @($script:PimShoResult.lines)) { Say ("secret hand-over: " + $l.text) $(switch ($l.level) { 'changed' { 'Cyan' } 'warn' { 'Yellow' } default { 'DarkGray' } }) }
            } else { Say "  secret hand-over: not run -- $($shoVault.reason)" 'DarkGray' }
        } else { Say '  secret hand-over: not run -- no store connection on this job' 'DarkGray' }
    } catch { Say "  secret hand-over not checked: $($_.Exception.Message)" 'Yellow' }
    # ---- 2f-auth. AUTH-CONVERGE-1 (3.1.27, rule "five years, no contact: updates via the updater alone") -- THE STANDARD APPLIED ----
    # An install ALREADY on the built-in sign-in is brought to the current standard by this job's own identity
    # (engine/_shared/PIM-BuiltinAuth.ps1 Invoke-PimBuiltinAuthConverge): the API scope user_impersonation exposed + the Azure
    # CLI pre-authorised on the app registration this updater OWNS (Application.ReadWrite.OwnedBy -- one it does not own is
    # reported, never forced), THEN the provider loginParameters (only once the scope reads back) and excludedPaths = exactly the
    # two protected-resource metadata paths on authConfigs/current (its Contributor on the resource group). Never a secret,
    # never a role, never a wider excluded path; every write read back. Turning the built-in sign-in ON stays setup's. The
    # read-only check below (2f-quater) then reports the result. Never fails the update.
    $script:PimBuiltinAuthConverge = $null
    try {
        # a write waits out "an operation is in progress" on the Manager (bounded, Invoke-PimArmBusyRetry); a read goes straight through
        $bcArm = { param($m, $p, $b) if ($null -ne $b) { Invoke-PimArmBusyRetry -Write { Invoke-PimArm -Method $m -Path $p -Body $b } } else { Invoke-PimArm -Method $m -Path $p } }
        $bcGraph = { param($m, $p, $b) if ($null -ne $b) { Invoke-PimGraph -Method $m -Path ('/' + "$p".TrimStart('/')) -Body $b } else { Invoke-PimGraph -Method $m -Path ('/' + "$p".TrimStart('/')) } }
        $script:PimBuiltinAuthConverge = Invoke-PimBuiltinAuthConverge -Arm $bcArm -Graph $bcGraph -SubscriptionId $sub -ResourceGroup $rg -ManagerApp $managerApp -UpdaterObjectId "$aoMe"
        foreach ($l in @($script:PimBuiltinAuthConverge.lines)) { Say ("converge: " + $l.text) $(switch ($l.level) { 'changed' { 'Cyan' } 'warn' { 'Yellow' } default { 'DarkGray' } }) }
    } catch { Say "  built-in sign-in not converged: $($_.Exception.Message)" 'Yellow' }
    # ---- 2f-front. FRONT-LEFTOVER-CLEAN-1 (3.1.27) -- THE RETIRED SIGN-IN FRONT'S LEFTOVERS, BY THE INSTALL'S OWN IDENTITY ----
    # ONLY after this run reads back that NO role assignment remains on <vault>/keys/signin-front (the control plane removes
    # those): the front's database state (schema signin), the Manager's PIM_SIGNIN_FRONT_* / SIGNIN_* settings, the old
    # https://<fqdn>/signin-oidc reply URL (on a registration it owns; /.auth/login/aad/callback kept). The role-less signin-front
    # key itself is ACCEPTED-INERT (Invardia 2026-11-15): kept, never deleted, no key-delete right needed, an OK state. A key
    # with any role assignment, or a sign-in front still on the Manager = NOTHING removed. A right this identity lacks is
    # REPORTED, never added (engine/_shared/PIM-BuiltinAuth.ps1 Invoke-PimSigninFrontLeftoverClean). Never fails the update.
    $script:PimSigninFrontLeftover = $null
    try {
        $flExec = $null; $flScalar = $null; $flSkip = ''
        if ("$csSize".Trim()) {
            $flCs = "$csSize"
            $flExec = { param($q) [void](Invoke-PimSqlNonQuery -ConnectionString $flCs -Sql $q) }
            $flScalar = { param($q) Invoke-PimSqlScalar -ConnectionString $flCs -Sql $q }
            # SCHEMA-QUIESCE-818: dropping schema signin is DDL -- not while a PIM job runs (the next update does it)
            if (-not $script:PimSchemaQuiet) { $flQ = Invoke-PimUpdaterSchemaQuiesce -Cs "$csSize" -Once; if (-not $flQ.go) { $flSkip = ($flQ.line -replace '^schema quiesce: ', '') } }
        }
        $script:PimSigninFrontLeftover = Invoke-PimSigninFrontLeftoverClean -Arm $bcArm -Graph $bcGraph -SqlExec $flExec -SqlScalar $flScalar -SqlSkipReason $flSkip `
                                             -SubscriptionId $sub -ResourceGroup $rg -ManagerApp $managerApp -UpdaterObjectId "$aoMe"
        foreach ($l in @($script:PimSigninFrontLeftover.lines)) { Say ("converge: " + $l.text) $(switch ($l.level) { 'changed' { 'Cyan' } 'warn' { 'Yellow' } default { 'DarkGray' } }) }
        if ("$($script:PimSigninFrontLeftover.state)" -eq 'partial') { $fixByHand += [int][math]::Max(1, [int]$script:PimSigninFrontLeftover.warnings) }
    } catch { Say "  sign-in front leftovers not cleaned: $($_.Exception.Message)" 'Yellow' }
    # ---- 2f-quater. BUILT-IN-AUTH-1 (owner 2026-11-14) -- THE BUILT-IN SIGN-IN STANDARD, REPORTED ONLY --------------------
    # The same standard the install writes (engine/_shared/PIM-BuiltinAuth.ps1): built-in authentication on with the federated
    # credential (no client secret), the token store, the account picker and the 8-hour session; the Manager verifying the signed
    # token; ONE container (no sign-in front); id-pim-web with Blob Data Contributor on pim-auth-tokens only and NO Key Vault role.
    # ARM + Graph GET only: the updater NEVER writes a sign-in setting or a role (P9) -- a difference is a converge line + the setup
    # step 'builtin-signin' (fixed by setup through the Support app). An install on the opt-in sign-in front is n/a (never moved back).
    $script:PimBuiltinAuthResult = $null
    try {
        $baArm = { param($m, $p, $b) if ("$m" -ne 'GET') { throw "the built-in sign-in check is read only (refused $m)" }; Invoke-PimArm -Method GET -Path $p }
        $baGraph = { param($m, $p, $b) if ("$m" -ne 'GET') { throw "the built-in sign-in check is read only (refused $m)" }; Invoke-PimGraph -Path ('/' + "$p".TrimStart('/')) }
        $baTid = Get-PimUpdaterTenantIdOnce -SubscriptionId $sub
        $script:PimBuiltinAuthResult = Invoke-PimBuiltinAuthCheck -Arm $baArm -Graph $baGraph -SubscriptionId $sub -ResourceGroup $rg -ManagerApp $managerApp -TenantId $baTid
        foreach ($l in @($script:PimBuiltinAuthResult.lines)) { Say ("converge: " + $l.text) $(switch ($l.level) { 'warn' { 'Yellow' } default { 'DarkGray' } }) }
        if ("$($script:PimBuiltinAuthResult.state)" -eq 'missing') { $fixByHand++ }
    } catch { Say "  built-in sign-in not checked: $($_.Exception.Message)" 'Yellow' }
    # ---- 2f-days. FIXED 2026-11-27 (3.1.72 final review D3, for 3.1.73) -- AN UNREADABLE CODE DAY PATTERN IS A FIX-BY-HAND ITEM ----
    # PIM_UPDATE_NIGHTLY_DAYS that cannot be read keeps this install security-only (no code update ever, fail safe). It is no
    # longer only a run-log line: counted "to fix by hand" here, and recorded for the heartbeat (setupFacts updaterCodeDays,
    # step 2g below -> the setup control 'updater-schedule' = wrong / disabled). ⛔ SUPERSEDED: "unreadable = a run-log line".
    $script:PimCodeDaysFact = $null
    try {
        $script:PimCodeDaysFact = Get-PimUpdateNowCodeDaysFact -Days "$($env:PIM_UPDATE_NIGHTLY_DAYS)"
        if ("$($script:PimCodeDaysFact.state)" -eq 'unreadable') { $fixByHand++; Say ("converge: " + $script:PimCodeDaysFact.line) 'Yellow' }
    } catch { Say "  the code day pattern was not checked: $($_.Exception.Message)" 'DarkGray' }
    # ---- 2g. FLEET-SETUPSTEPS (framework contract with Invardia, 2026-11-03) -- THE ONE-TIME STEPS, CHECKED ON EVERY RUN ----
    # READ ONLY (ARM GET + one SQL scalar): private network, the Jobs Operator role + SchedulerTickJobId, CR8 (registry admin
    # user, Key Vault purge protection, no SAS in the update source, SQL auditing), the front's key + schema + private vault,
    # the pull / publish jobs' Reader on themselves, the as-built state. Kept for the run record (UpdateState.setupFacts);
    # the heartbeat turns them into setupSteps (engine/_shared/PIM-SetupSteps.ps1). Never fails the update.
    try {
        $ssSql = $null
        if ("$csSize".Trim()) { $ssCs = "$csSize"; $ssSql = { param($q) Invoke-PimSqlScalar -ConnectionString $ssCs -Sql $q } }
        $ssF = Get-PimSetupStepUpdaterFacts -SubscriptionId $sub -ResourceGroup $rg -ManagerApp $managerApp -Arm $armSeam -SqlScalar $ssSql `
                   -ConvergeLines @(if ($cv) { @($cv.lines) }) -JobSelfId $si -SqlAudit $sa -AsBuilt $ab -DbInit $db -SourceUrl "$($env:PIM_UPDATE_SOURCE_URL)"
        # OPEN-27: the database tier against the product tier, kept in the run record (UpdateState.setupFacts: sqlTier =
        # ok | raised | below | pinned-below | n/a | unknown, sqlTierCurrent, sqlTierDetail) -- support reads it; the agreed setupSteps
        # list is unchanged (a new step key is Invardia's to agree).
        try { $stF = Get-PimSqlTierFact -Result $script:PimSqlTierResult; foreach ($k in @($stF.Keys)) { $ssF[$k] = $stF[$k] } } catch { }
        # G3A-COPY-LEFTOVER: the pull job's own database user + whether its identity is still in the SQL admin group, kept in the
        # run record (downlinkDbUser = ok | missing | n/a | unknown; downlinkInAdminGroup = yes | no | n/a | unknown) -- support
        # reads it before the membership is removed; the agreed setupSteps list is unchanged (a new step key is Invardia's to agree).
        try { $dlF = Get-PimDownlinkSqlUserSetupFact -Result $dlu; foreach ($k in @($dlF.Keys)) { $ssF[$k] = $dlF[$k] } } catch { }
        # APP-REG-OWNER: whether the updater owns PIM's product app registrations and has proven it (appRegOwner = ok | missing |
        # n/a | unknown; appRegOwnerProof = ok | pending | n/a | unknown + utc) -- support reads it before the Support app leaves
        # as an owner; the agreed setupSteps list is unchanged (a new step key is Invardia's to agree).
        try { $aoF = Get-PimAppRegOwnerSetupFact -Result $aoR; foreach ($k in @($aoF.Keys)) { $ssF[$k] = $aoF[$k] } } catch { }
        # NAM-03 / framework 12.11c item 3 + ruling (b) (step key 'identity-names', Invardia 2026-11-07): every role runs as
        # id-pim-<role> AND no OLD identity (a shared id-pim-<token>, a named variant, a system-assigned one) still holds an Azure
        # or Graph right (identityNames = ok | missing | n/a | unknown, identityNamesDetail = "app: identity" pairs + "clean-up
        # pending: <identity> still holds rights"). ARM + Graph GET only; a failed read = not read, never fails the update.
        $inGraph = { param($m, $p, $b) Invoke-PimGraph -Method $m -Path $p }
        try { $inF = Read-PimIdentityNamesFact -Arm $armSeam -Graph $inGraph -SubscriptionId $sub -ResourceGroup $rg; foreach ($k in @($inF.Keys)) { $ssF[$k] = $inF[$k] } } catch { $ssF['identityNames'] = 'unknown'; $ssF['identityNamesDetail'] = 'the identity names were not checked this run' }
        # SEC-10 (step 2f-ter): the move's own fact (secretsToKeyVault = ok | missing | n/a | unknown | off + how + detail) -- the
        # setup step keyvault-secrets-only takes WHO fixes it from here (Get-PimSkvSetupStepState: rights missing = support-app)
        try { $skF = Get-PimSkvSetupFact -Result $script:PimSkvResult; foreach ($k in @($skF.Keys)) { $ssF[$k] = $skF[$k] } } catch { }
        # SECRETS-WRITE (step 2f-ter-ter, Invardia 2026-12-11): relaySecretName = moved | not-needed | failed (+ a detail with no
        # secret name) -> setup step relay-secret-name, so Invardia counts the installs that moved
        try { $rmF = Get-PimShoRelayMoveSetupFact -Result $script:PimRelayMoveResult; foreach ($k in @($rmF.Keys)) { $ssF[$k] = $rmF[$k] } } catch { }
        # BUILT-IN-AUTH-1 (step 2f-quater): the sign-in standard's fact (builtinSignin = ok | missing | n/a | unknown + detail) -> setup step builtin-signin
        if ($script:PimBuiltinAuthResult) { $ssF['builtinSignin'] = "$($script:PimBuiltinAuthResult.state)"; $ssF['builtinSigninDetail'] = ConvertTo-PimSetupStepDetail -Text "$($script:PimBuiltinAuthResult.detail)" }
        # D3 (3.1.73, step 2f-days): updaterCodeDays = ok | unreadable -> the heartbeat's setup control 'updater-schedule'
        if ($script:PimCodeDaysFact) { $ssF['updaterCodeDays'] = "$($script:PimCodeDaysFact.state)" }
        # JOB-RUN-LIMIT (3.1.92): runLimits = ok | wrong | unknown + runLimitsDetail (the jobs + limits not as designed) -> the setup control 'run-limits'
        if ($script:PimRunLimitFact) { $ssF['runLimits'] = "$($script:PimRunLimitFact.runLimits)"; $ssF['runLimitsDetail'] = ConvertTo-PimSetupStepDetail -Text "$($script:PimRunLimitFact.runLimitsDetail)" }
        # UPDATER-SWEEP-RIGHT-1 (Invardia 2026-12-08; RIGHTS-1.8): may this updater's database user run the support-grant sweep
        # (step 2-sj)? ONE SELECT as the updater (updaterSweepRight = ok | missing | n/a | unknown) -> setup step live-rights-updater
        if (Get-Command Read-PimUpdaterSupportSweepRightFact -ErrorAction SilentlyContinue) {
            try { $swF = Read-PimUpdaterSupportSweepRightFact -SqlScalar $ssSql; foreach ($k in @($swF.Keys)) { $ssF[$k] = $swF[$k] } } catch { $ssF['updaterSweepRight'] = 'unknown' }
            if ("$($ssF['updaterSweepRight'])" -eq 'missing') { Say "converge: the updater may NOT run the support-grant sweep ($($ssF['updaterSweepRightDetail'])) -- the grant job and the hourly job still sweep" 'Yellow' }
        }
        # RIGHTS-1 + RIGHTS-1.8 (3.1.99): what every identity of PIM really holds (Azure, Microsoft Graph, Entra roles) against this
        # version's approved list (liveRights) -> setup steps live-rights-<role>. GET only: a missing right is named, never granted here.
        try {
            $lrVer = [IO.File]::ReadAllText((Join-Path $solRoot 'VERSION')).Trim()
            # BUG-LIVE-RIGHTS-TENANT-1 (3.1.104) + review nit (3.1.105): the run's one tenant answer (Get-PimUpdaterTenantIdOnce); none =
            # Read-PimLiveRights reads the subscription's tenantId itself
            $lrTid = Get-PimUpdaterTenantIdOnce -SubscriptionId $sub
            # ENGINE-OWN-ROLES-1 (3.1.108): the engine's own report of its Entra roles (pim.Settings, written by its tenant-cache job;
            # one SELECT as the updater). Used for id-pim-engine only when Graph will not name the roles to the updater; none = as before
            $lrEo = $null
            if ($ssSql -and "$ssCs".Trim()) { try { $lrEo = Get-PimSqlSettingRaw -ConnectionString $ssCs -Name (Get-PimLiveRightsEngineReportSettingName) } catch { $lrEo = $null } }
            # the image job does not say that it repairs this job: the engine still needs its right here, so the list counts it as missing when it is gone
            $lrNeed = @(if ($ssF['engineUpdaterRightsWait'] -eq $true -or $ssF['engineUpdaterRightsNoRepair'] -eq $true) { 'engine-repairs-updater' })
            $lrR = Read-PimLiveRights -SubscriptionId $sub -ResourceGroup $rg -TenantId $lrTid -Version $lrVer -EngineOwnRoles $lrEo -NeededFeatures $lrNeed `
                       -Arm { param($m, $p, $v) if ($p -match '/roleDefinitions/') { Invoke-PimArm -Method $m -Path $p -ApiVersion $v } else { Invoke-PimArm -Method $m -Path $p -ApiVersion $v -All } } `
                       -Graph { param($p) if (Test-PimLiveRightsListPath -Path $p) { Invoke-PimGraph -All -Path "/$p" } else { Invoke-PimGraph -Path "/$p" } }
            if ($lrR.read) { $ssF['liveRights'] = @($lrR.identities | ForEach-Object { [ordered]@{ role = $_.role; state = $_.state; detail = (ConvertTo-PimSetupStepDetail -Text $_.detail)
                    # RIGHTS-SCOPE-WIDER-1 wire (Invardia, PIM 3.1.108): the rights held above their approved place, exactly
                    # { state wider; identity; role (GUID); heldScope; approvedScope } -- a row not in that shape is not sent
                    # (RIGHTS-NO-GAPS-1 point 6, 3.1.109: also approvedScope null = no approved row, and state wrong = another condition)
                    wider = @(@($_.wider) | ForEach-Object { ConvertTo-PimLiveRightsWire -Row $_ } | Where-Object { $null -ne $_ }) } }) }
            else { Say "converge: the rights of PIM's identities could not be read ($($lrR.error))" 'Yellow' }
            foreach ($x in @($lrR.identities)) { Say "converge: rights of $($x.name): $($x.detail)$(if ($x.why) { " ($($x.why))" })" $(if ($x.state -eq 'missing') { 'Yellow' } else { 'DarkGray' }) }
        } catch { Say "converge: the rights of PIM's identities could not be read ($((("$($_.Exception.Message)") -split "`n")[0]))" 'Yellow' }
        # TOKEN-DENY-EVERY-RUN-1 (3.1.93): the read role's token-table DENY as the schema step read it back this run (tokenDeny = ok |
        # missing | n/a | unknown + tokenDenyDetail + tokenDenyDbOwner) -> setup step live-rights-updater (read back when the updater holds
        # no db_owner: the support SQL step sets the DENY). No schema step this run = no key (the last record's is not guessed)
        if ($script:PimTokenDenyResult -and (Get-Command Get-PimSignedTokenDenySetupFact -ErrorAction SilentlyContinue)) {
            try { $tdF = Get-PimSignedTokenDenySetupFact -Result $script:PimTokenDenyResult; foreach ($k in @($tdF.Keys)) { $ssF[$k] = $tdF[$k] } } catch { }
            if ("$($ssF['tokenDeny'])" -eq 'missing') { Say "converge: $($ssF['tokenDenyDetail'])" 'Yellow' }
        }
        # SCHEMA-OWNER-1 (3.1.109): database check 3 as the access step read it this run (dbCheck3 + detail + time)
        if ($script:PimAccessRefusalFact) { foreach ($k in @($script:PimAccessRefusalFact.Keys)) { $ssF[$k] = $script:PimAccessRefusalFact[$k] } }
        # SUPPORT-READ-VIEW-CHECK-1 (3.1.97): database check 2 on every run (read only, as the
        # updater). dbCheck2 = ok | missing | unknown + count + detail + time -> setup step live-rights-updater, and the
        # condition PIM Manager reads before signed requests can be switched to enforce. The log says no name and no reason (a
        # customer can read it): Invardia's internal note has the query that names them.
        if (Get-Command Test-PimSignedTokenViews -ErrorAction SilentlyContinue) {
            $tvR = Test-PimSignedTokenViews -ConnectionString "$csSize"
            $tvF = Get-PimSignedTokenViewSetupFact -Result $tvR; foreach ($k in @($tvF.Keys)) { $ssF[$k] = $tvF[$k] }
            if (-not $tvR.ok) { Say "converge: $($tvR.line)" 'Yellow' }
        }
        # 3.1.97: an EMPTY 'SignedRequests' row -> off, once (also when this run had no schema step to do)
        $esF = Repair-PimSignedRequestEmptySetting -ConnectionString "$csSize"; if ($esF.line) { Say "converge: $($esF.line)" $(if ($esF.ok) { 'Green' } else { 'Yellow' }) }
        # 3.1.97: the engine jobs' own sign-in audience -> the run record (engineAudience = ok | failed | unknown + detail)
        $eaF = Invoke-PimUpdaterEngineAudience; $ssF['engineAudience'] = "$($eaF.state)"; $ssF['engineAudienceDetail'] = ConvertTo-PimSetupStepDetail -Text "$($eaF.line)"
        # ENDPOINTS (3.1.99): the install's own resource group -> the run record -> ResourceGroup on the heartbeat and the setup report
        if ($rg -match '^[A-Za-z0-9._()-]{1,90}$') { $ssF['resourceGroup'] = $rg }
        $script:PimSetupFacts = $ssF
        $ssUnk = @(@($ssF.Keys) | Where-Object { $_ -notin @('checkedUtc', 'asBuiltDetail', 'dbJobDetail', 'appRegOwnerDetail', 'appRegOwnerProofUtc', 'appRegOwnerProofDetail', 'sqlTierDetail', 'sqlTierCurrent', 'downlinkDbUserDetail', 'identityNamesDetail', 'builtinSigninDetail', 'updaterSweepRightDetail', 'relaySecretNameDetail', 'runLimitsDetail', 'tokenDenyDetail', 'tokenDenyDbOwner', 'dbCheck2Detail', 'dbCheck2Count', 'dbCheck2Utc', 'dbCheck3Detail', 'dbCheck3Utc', 'engineAudienceDetail') -and ($null -eq $ssF[$_] -or "$($ssF[$_])" -eq 'unknown') })
        Say ("setup steps: facts recorded for the heartbeat$(if ($ssUnk.Count) { " (not readable: $($ssUnk -join ', '))" })") 'DarkGray'
    } catch { Say "  setup steps not checked: $($_.Exception.Message)" 'Yellow' }
    # ---- 2g-bis. KV-POLICY-DENIED-PRIVATE / framework installer rule 11 -- A PRIVATE INSTALL'S KEY VAULT IS PRIVATE ------------
    # Only where the install IS private (its environment is internal, step 2g's fact). PIM's OWN Key Vault -- the one proven by what
    # the install uses (Get-PimSkvOwnVault) -- is PATCHED to the rule-11 shape and READ BACK, then given its private endpoint (beside
    # the SQL endpoint) in privatelink.vaultcore.azure.net (Invoke-PimKeyVaultRule11, the installer's own routine). Any other vault in
    # the group may be the customer's: NEVER written, one line. Nothing proven = nothing written. A public install: nothing.
    # Reported, never fails the update; what the updater may not do (e.g. a central zone it cannot write) is said in yellow.
    try {
        if ($script:PimSetupFacts -and $script:PimSetupFacts['privateNetwork'] -eq $true -and (Get-Command Invoke-PimKeyVaultRule11 -ErrorAction SilentlyContinue)) {
            $kvRgPath = "/subscriptions/$sub/resourceGroups/$rg"
            $kvArm = { param($m, $p, $b)
                try { if ($null -ne $b) { Invoke-PimArm -Method $m -Path $p -Body $b } else { Invoke-PimArm -Method $m -Path $p } }
                catch { if ($m -eq 'GET' -and "$($_.Exception.Message)" -match '(?i)\b404\b|NotFound|ResourceNotFound') { $null } else { throw } } }
            $kvInst = Read-PimSkvInstall -Arm $kvArm -SubscriptionId $sub -ResourceGroup $rg
            $kvOwn = Get-PimSkvOwnVault -Install $kvInst -ResourceGroupId $kvRgPath -ManagerApp $managerApp
            $kvSql = ("$(if ("$($env:PIM_SqlServer)".Trim()) { $env:PIM_SqlServer } else { $global:PIM_SqlServer })".Trim() -split '\.')[0]
            if ($kvOwn.ok) {
                $kv11 = Invoke-PimKeyVaultRule11 -Arm $kvArm -VaultId $kvOwn.id -SqlServerName $kvSql -Proven -NameState { param($h) Get-PimPrivateNameState -HostName $h }
                foreach ($l in @($kv11.lines)) { Say ("private vault: " + $l.text) $(switch ($l.level) { 'changed' { 'Cyan' } 'warn' { 'Yellow' } default { 'DarkGray' } }) }
            }
            if (-not @($kvInst.vaults).Count) { Say 'private vault: no Key Vault in the resource group' 'DarkGray' }
            elseif (-not $kvOwn.ok) { Say "private vault: not changed -- $($kvOwn.reason), so none of them is taken for PIM's own: $(@(@($kvInst.vaults) | ForEach-Object { $kvD = @(Get-PimKeyVaultRule11Drift -Vault $_); "$($_.name) ($(if ($kvD.Count) { 'not private' } else { 'private' }))" }) -join ', ')" 'DarkGray' }
            elseif (@($kvOwn.others).Count) { Say "private vault: $(@($kvOwn.others) -join ', ') left alone -- not PIM's own" 'DarkGray' }
        }
    } catch { Say "  private vault not checked: $($_.Exception.Message)" 'Yellow' }
    # ---- 2g-ter. framework installer rule 11d (2026-11-04) -- THE RETURN ROUTE, REPORTED ONLY -----------------------------
    # Found live at a customer install: without a route for the customer's internal ranges -> the hub firewall on the app
    # subnet, the replies to the LAN leave by Azure's default route and the private web app times out. Only where the install
    # IS private and was given -InternalRanges / -FirewallIp (recorded as tags on its resource group). READ ONLY: GET only --
    # the updater NEVER creates or changes a route (a wrong next hop would cut the LAN off; the network is the customer's
    # decision). A missing route is a yellow line with the network hand-off text. Never fails the update.
    try {
        if ($script:PimSetupFacts -and $script:PimSetupFacts['privateNetwork'] -eq $true -and (Get-Command Get-PimReturnRouteReport -ErrorAction SilentlyContinue)) {
            $rrGet = { param($m, $p, $b)
                if ($m -ne 'GET') { throw "the return-route check is read only (refused $m)" }
                try { Invoke-PimArm -Method GET -Path $p } catch { if ("$($_.Exception.Message)" -match '(?i)\b404\b|NotFound|ResourceNotFound') { $null } else { throw } } }
            $rrRep = Get-PimReturnRouteReport -SubscriptionId $sub -ResourceGroup $rg -ManagerApp $managerApp -Arm $rrGet
            Say $rrRep.text $(switch ($rrRep.state) { 'missing' { 'Yellow' } 'unknown' { 'Yellow' } default { 'DarkGray' } })
        }
    } catch { Say "  return route not checked: $($_.Exception.Message)" 'Yellow' }
    # ---- 2h on the 'ahead' exit: no roll there, so the web identity trim (WEB-TRIM-1, below) runs after this converge.
    # After a roll it is NOT run here (that call waits for the jobs and this job to be rolled: after "done").
    if ($When -eq 'ahead of the ring') { try { Invoke-PimUpdaterWebTrimStep -When $When } catch { Say "  web identity not trimmed (the update is unaffected): $($_.Exception.Message)" 'Yellow' } }
}

# ---- 2h. WEB-TRIM-1 (REQUIREMENTS 102, owner 2026-11-16 "Auto-remove excess") -- THE WEB IDENTITY TRIMMED TO ITS APPROVED SET ----
# On EVERY update, ONCE per run, and only AFTER the roll: called after the Manager rolled healthy and every job was rolled
# (step "done", before the outcome is recorded) and on the 'ahead' exit -- never before or during a roll, so a trim never
# blocks or rolls back an update. It REPORTS and takes nothing away (NO-RIGHT-TAKEN-1); only PIM_WEB_TRIM=remove on this job, which a person sets, removes. Of the internet-facing id-pim-web (resolved from the Manager app, never by
# name alone; a Manager not moved to it = nothing). What this updater's OWN rights already allow is removed and read back;
# the rest is REPORTED: a yellow line, ONE admin mail (queued for the engine: the SECURE-WEB-1 notify path), ONE fix request
# per item (register-once). It grants nothing (engine/_shared/PIM-WebIdentityTrim.ps1). PIM_WEB_TRIM=off on this job switches
# it off; dryrun = read and classify only. A trim problem is a warning, never a failed update.
$script:PimWebTrimRan = $false
$script:PimWebTrimResult = $null
# ---- 2h-ter. FIRST-SUPERADMIN-1 (A) -- NOTHING STANDING LEFT AFTER THE FIRST SUPERADMIN ------------------------------------
# The database job's identity held Key Vault Secrets Officer on the ONE secret 'pim-first-superadmin' (the install's own vault,
# named on the job as PIM_KeyVaultId). Once that secret is gone (used or refused), every role assignment on it is removed and
# read back -- where this updater's own rights allow; else REPORTED (a line; the installer's next run removes it). While the
# secret is still there it stays (the job needs it). REMOVALS ONLY; a problem is a line, never a failed update.
function Invoke-PimUpdaterEsbStep {
    # ENV-SUPERADMIN-BIND-1 (step 2d-esb): PIM_SuperAdmins on the Manager app bound to Entra object ids
    # (engine/_shared/PIM-EnvSuperAdminBind.ps1). Called BEFORE the Manager roll and in the converge. Never throws.
    param([string]$When = 'update')
    try {
        $esbCs = ''; try { $esbCs = "$(Get-PimSqlConnectionString)" } catch { $esbCs = '' }
        if (-not $esbCs.Trim()) { Say "  SuperAdmin binding ($When): not run -- no store connection on this job" 'DarkGray'; return }
        $esb = Invoke-PimEsbUpdaterStep -Arm { param($m, $p, $b) Invoke-PimArm -Method $m -Path $p } -Graph { param($m, $p, $b) Invoke-PimGraph -Method $m -Path $p } `
                   -GetSetting { param($n) Get-PimSqlSettingRaw -ConnectionString $esbCs -Name $n } -SetSetting { param($n, $j) Set-PimSqlSetting -ConnectionString $esbCs -Name $n -ValueJson $j } `
                   -AppPath "/subscriptions/$sub/resourceGroups/$rg/providers/Microsoft.App/containerApps/$managerApp`?api-version=$script:PimAcaApi"
        foreach ($l in @($esb.lines)) { Say ("  SuperAdmin binding ($When): " + $l.text) $(switch ($l.level) { 'changed' { 'Cyan' } 'warn' { 'Yellow' } default { 'DarkGray' } }) }
        # DATA-PIM-001b: PIM_Admins + PIM_DelegatedAdmins bound the same way into their own record (EnvAdminBinding); the hosted
        # Manager grants Admin / Delegated from those settings only by the bound object id
        $eab = Invoke-PimEsbUpdaterStep -Arm { param($m, $p, $b) Invoke-PimArm -Method $m -Path $p } -Graph { param($m, $p, $b) Invoke-PimGraph -Method $m -Path $p } `
                   -GetSetting { param($n) Get-PimSqlSettingRaw -ConnectionString $esbCs -Name $n } -SetSetting { param($n, $j) Set-PimSqlSetting -ConnectionString $esbCs -Name $n -ValueJson $j } `
                   -AppPath "/subscriptions/$sub/resourceGroups/$rg/providers/Microsoft.App/containerApps/$managerApp`?api-version=$script:PimAcaApi" `
                   -EnvNames @(Get-PimEabEnvNames) -SettingName (Get-PimEabSettingName) -Label 'Admins and Delegated admins' -LabelOne 'Admin / Delegated admin'
        foreach ($l in @($eab.lines)) { Say ("  Admin binding ($When): " + $l.text) $(switch ($l.level) { 'changed' { 'Cyan' } 'warn' { 'Yellow' } default { 'DarkGray' } }) }
    } catch { Say "  SuperAdmin binding ($When) not checked: $($_.Exception.Message)" 'Yellow' }
    # ---- 2d-dob. Review round 1 (security): DEPARTMENT OWNERS BOUND TO ENTRA OBJECT IDS -- the backfill ---------------------
    # The hosted Manager grants owner authority (My people, access requests, the company review, the sponsor rule, the derived
    # delegated profile) only by the bound object id. Every owner name of PIM-Definitions-Departments not bound yet is looked up
    # with a FRESH directory read (User.ReadBasic.All, no new right; an ambiguous name is never bound) and recorded in
    # pim.Settings 'DepartmentOwnerBinding', read back (engine/_shared/PIM-DeptOwnerBind.ps1). Counts only. Never fails the update.
    try {
        $dobCs = ''; try { $dobCs = "$(Get-PimSqlConnectionString)" } catch { $dobCs = '' }
        if (-not $dobCs.Trim() -or -not (Get-Command Invoke-PimDobUpdaterStep -ErrorAction SilentlyContinue)) { Say "  department owner links ($When): not run -- no store connection on this job" 'DarkGray'; return }
        $dob = Invoke-PimDobUpdaterStep -Graph { param($m, $p, $b) Invoke-PimGraph -Method $m -Path $p } -TenantId "$(Get-PimUpdaterTenantIdOnce -SubscriptionId $sub)" `
                   -GetSetting { param($n) Get-PimSqlSettingRaw -ConnectionString $dobCs -Name $n } -SetSetting { param($n, $j) Set-PimSqlSetting -ConnectionString $dobCs -Name $n -ValueJson $j } `
                   -ReadRows { Get-PimSqlRows -ConnectionString $dobCs -Entity 'PIM-Definitions-Departments' }
        foreach ($l in @($dob.lines)) { Say ("  department owner links ($When): " + $l.text) $(switch ($l.level) { 'changed' { 'Cyan' } 'warn' { 'Yellow' } default { 'DarkGray' } }) }
    } catch { Say "  department owner links ($When) not checked: $($_.Exception.Message)" 'Yellow' }
}
function Get-PimUpdaterDbInitStartGate {
    <#
      The gates of EVERY full database job run the updater starts (one place; the support legacy-owner step and the access-table
      refusal step use it): the job runs THIS release's image (the same tag as this updater), its identity's SQL admin group
      membership is proven, and no PIM job is running (unless this run already holds them quiet). Returns @{ start; reason }.
    #>
    param([Parameter(Mandatory)][string]$JobName, [AllowEmptyString()][string]$Cs = '')
    $gArm = { param($m, $p, $b) if ($null -ne $b) { Invoke-PimArm -Method $m -Path $p -Body $b } else { Invoke-PimArm -Method $m -Path $p } }
    $base = "/subscriptions/$sub/resourceGroups/$rg/providers/Microsoft.App/jobs"
    $j = $null; try { $j = & $gArm 'GET' "$base/$JobName`?api-version=2025-01-01" $null } catch { $j = $null }
    if (-not $j) { return @{ start = $false; reason = "no database job '$JobName'" } }
    $me = $null; try { $me = & $gArm 'GET' "$base/$selfJob`?api-version=2025-01-01" $null } catch { $me = $null }
    $jt = Get-PimAcaImageTag -Resource $j; $mt = Get-PimAcaImageTag -Resource $me
    if (-not $jt -or $jt -ne $mt) { return @{ start = $false; reason = "the database job runs '$jt', this updater '$mt' -- it must be on this release first" } }
    # SUPPORT-STEP-ONLY-1: a start for the support step alone that is still on the job's settings is taken off first
    $so = Clear-PimSupportLegacyOwnerOnly -Arm $gArm -SubscriptionId $sub -ResourceGroup $rg -JobName $JobName -SetEnv { param($s, $g, $jn, $v) Set-PimAcaJobEnvValues -SubscriptionId $s -ResourceGroup $g -JobName $jn -Values $v }
    if (-not $so.free) { return @{ start = $false; reason = "$($so.reason)" } }
    if ($so.changed) { Say "  database job: $($so.reason)" 'DarkGray' }
    $pf = $null; if ("$Cs".Trim()) { try { $pf = Get-PimDbInitStoredProof (Get-PimSqlSetting -ConnectionString $Cs -Name (Get-PimDbInitProofSetting)) } catch { $pf = $null } }
    $gG = { param($m, $p, $b) if ($null -ne $b) { Invoke-PimGraph -Method $m -Path $p -Body $b } else { Invoke-PimGraph -Method $m -Path $p } }
    $mg = Invoke-PimDbInitMembershipGate -Arm $gArm -Graph $gG -SubscriptionId $sub -ResourceGroup $rg -JobName $JobName -Proof $pf
    if (-not $mg.start) { return @{ start = $false; reason = "$($mg.reason)" } }
    if (-not $script:PimSchemaQuiet) {
        $q = Invoke-PimUpdaterSchemaQuiesce -Cs $Cs -Once
        if (-not $q.go) { return @{ start = $false; reason = ("$($q.line)" -replace '^schema quiesce: ', '') } }
    }
    return @{ start = $true; reason = '' }
}
function Invoke-PimUpdaterAccessGrantDenyJob {
    <#
      The access-table refusal is NOT proven and this updater cannot apply it (least privilege): START the install's admin
      database job (a plain start: its own definition runs the schema step as the SQL admin, which applies the refusal), through
      the same gates as every database job run (Get-PimUpdaterDbInitStartGate), at most once per release -- recorded, so it is
      not started again every 15 minutes; a retry only after that execution FINISHED without the refusal proven
      (Invoke-PimAccessGrantDenyJobStep). Returns its result (@{ started; line; ... }). Never throws.
    #>
    param([Parameter(Mandatory)][string]$Cs, [string]$When = 'update',
          # what this start is for (the log line only; the limit counts every reason together)
          [string]$Wait = 'waiting for the database job to apply the access-table refusal', [string]$Still = 'the refusal is still not proven',
          # -Rights: it is for the signed procedures, which wait for more than a trigger (DATABASE-LOOK-1)
          [switch]$Rights)
    try {
        # what the last look of that job found can hold the very step this start is for: then that is the reason, and it is not started for it again and again
        $djHold = Get-PimSqlDatabaseLookHold -ConnectionString $Cs -TriggersOnly:(-not $Rights) -Record $(try { Get-PimSqlSettingRaw -ConnectionString $Cs -Name (Get-PimSqlDatabaseLookName) } catch { $null }) -Query { param($c0, $sql) @(Invoke-PimSqlQuery -ConnectionString $Cs -Sql $sql) }
        if ($djHold) { $Wait = "the database job waits. $($djHold.why)"; $Still = 'that is still so' }
        $djJob = 'ca-pim-dbinit'
        try { $djRec = Get-PimSqlSetting -ConnectionString $Cs -Name 'InstallNames'; $djJob = Get-PimDbInitJobName -ManagerApp $managerApp -Record $djRec } catch { $djJob = 'ca-pim-dbinit' }
        $djVer = ''; try { $djVer = "$(Get-Content -LiteralPath (Join-Path $solRoot 'VERSION') -Raw -ErrorAction Stop)".Trim() } catch { $djVer = '' }
        $djBase = "/subscriptions/$sub/resourceGroups/$rg/providers/Microsoft.App/jobs/$djJob"
        return (Invoke-PimAccessGrantDenyJobStep -Version $djVer -JobName $djJob -Wait $Wait -Still $Still -Held:([bool]$djHold) -StillThere:([bool]($djHold -and $djHold.there)) `
                    -GetRecord { Get-PimSqlSettingRaw -ConnectionString $Cs -Name (Get-PimAccessGrantDenyJobSettingName) } `
                    -SetRecord { param($j) Set-PimSqlSetting -ConnectionString $Cs -Name (Get-PimAccessGrantDenyJobSettingName) -ValueJson $j } `
                    -ExecutionStatus { param($e) "$((Invoke-PimArm -Method GET -Path "$djBase/executions/$e`?api-version=2025-01-01").properties.status)" } `
                    -Gate { Get-PimUpdaterDbInitStartGate -JobName $djJob -Cs $Cs } `
                    -Start { Start-PimAcaJobExecution -SubscriptionId $sub -ResourceGroup $rg -Name $djJob })
    } catch { return @{ started = $false; line = "$Wait; it was not started ($((("$($_.Exception.Message)") -split "`n")[0]))" } }
}
function Invoke-PimUpdaterAccessGrantStep {
    <#
      DATA-PIM-001 (framework DATA-IN-SQL-1 point 2a + point 3; 3.1.107 security release) -- step 0-ag. Manager access is
      COPIED into pim.AccessGrant: every pim.Settings 'ManagerAccess' entry with an object id (unbound ones bound first by the
      binder's directory lookup) and every BOUND entry of EnvSuperAdminBinding / EnvAdminBinding (the role from the Manager's
      own PIM_Admins / PIM_DelegatedAdmins names), written through pim.usp_AccessGrantSet, compared row by row (zero
      differences), recorded in pim.Settings 'AccessGrantMigration'. A MIRROR of its own rows, re-synced on EVERY run
      (idempotent; ended through the procedure's change with ValidTo, never deleted; a row it did not write is never touched);
      once in step it only lowers or ends its own rows (Invoke-PimAccessGrantMigration). pim.Settings 'ManagerAccess' and the
      PIM_* env names are LEFT in place (never read for a role here; the list follows the table for a rollback). The table + procedure are made sure of
      first (additive, idempotent) -- the run that rolls this release's Manager is the PREVIOUS updater's, so this release's
      own follow-up run is the first to get here. Returns @{ ok; done } -- ok=$false BEFORE a roll = the Manager does not roll.
      Never throws.
      ACCESS-COPY-WARN-REPORT-1: copied=$false = the copy did not complete THIS run, on any of the three calls: said, and reported to
      Invardia as one warning a day (UPDATE-ACCESS-COPY-FAILED), tried again with the run's outcome when it cannot be registered now.
      ACCESS-ROLL-STUCK-1: the refusal of direct writes not proven while the update goes on = one warning a day the same way; read as
      missing, or not read in three update runs in a row = with a defect item (Register-PimAccessRefusalReport). A later check that is fine ends it.
    #>
    param([string]$When = 'update', [switch]$CopyOnly)   # -CopyOnly: table + copy, not the check of the refusal (a later call of this run makes it)
    $res = @{ ok = $false; done = $false; copied = $false; denyVerified = $false; reason = '' }
    $agAdmOk = $true; $agCs = ''
    $script:PimAccessCopyWhy = 'the copy did not run'; $script:PimAccessCopyOverdue = $false   # '' = copied (or its report is registered)
    if (-not $script:PimAccessRefusalFact -and -not $CopyOnly) { $script:PimAccessRefusalFact = Get-PimAccessRefusalSetupFact -Result $null }   # not read yet = unknown, never good
    try {
        try { $agCs = "$(Get-PimSqlConnectionString)" } catch { $agCs = '' }
        if (-not $agCs.Trim()) { Say "  Manager access ($When): not copied -- no store connection on this job" 'Yellow'; return $res }
        $agInit = Initialize-PimAccessGrantStore -ConnectionString $agCs
        foreach ($l in @($agInit.lines)) { Say "  Manager access ($When): $l" 'Yellow' }
        if (-not $agInit.ok) { $script:PimAccessCopyWhy = 'the access table could not be made sure of'; return $res }
        # the names in the Manager's own PIM_SuperAdmins / PIM_Admins / PIM_DelegatedAdmins: a binding counts only for a name that stands there
        $agSup = @(); $agAdm = @(); $agDel = @()
        try {
            $agApp = Invoke-PimArm -Method GET -Path "/subscriptions/$sub/resourceGroups/$rg/providers/Microsoft.App/containerApps/$managerApp`?api-version=$script:PimAcaApi"
            $agNames = Get-PimAccessGrantAppNames -App $agApp
            if (-not $agNames.known) { throw $agNames.why }   # not known is never "empty"
            $agSup = @($agNames.super); $agAdm = @($agNames.admins); $agDel = @($agNames.delegated)
        } catch { $agAdmOk = $false; Say "  Manager access ($When): the people named in the Manager's own settings could not be read ($((("$($_.Exception.Message)") -split "`n")[0])) -- a first copy waits; in a copy that was made before, their rows stay as they are this run" 'Yellow' }
        $agTid = Get-PimUpdaterTenantIdOnce -SubscriptionId $sub
        $mig = Invoke-PimAccessGrantMigration -TenantId $agTid -SuperNames $agSup -AdminNames $agAdm -DelegatedNames $agDel -AdminNamesKnown $agAdmOk `
                   -GetSetting { param($n) Get-PimSqlSettingRaw -ConnectionString $agCs -Name $n } `
                   -SetSetting { param($n, $j) Set-PimSqlSetting -ConnectionString $agCs -Name $n -ValueJson $j } `
                   -Graph { param($m, $p, $b) Invoke-PimGraph -Method $m -Path $p } `
                   -SetGrant { param($g) Set-PimAccessGrant -ConnectionString $agCs -Action 'set' -ObjectId "$($g.objectId)" -TenantId "$($g.tenantId)" -Role "$($g.role)" -DisplayName "$($g.displayName)" `
                                   -GrantedBy 'migration' -Reason "copied into the access table from $($g.source)" -Actor $selfJob -ActorSource 'update' } `
                   -SetFirst { param($gs) Set-PimAccessGrantsTogether -ConnectionString $agCs -Grants $gs -GrantedBy 'migration' -Actor $selfJob -ActorSource 'update' } `
                   -EndGrant { param($g) Set-PimAccessGrant -ConnectionString $agCs -Action 'change' -ObjectId "$($g.objectId)" -TenantId "$($g.tenantId)" -Role "$($g.role)" -DisplayName "$($g.displayName)" `
                                   -ValidTo $g.validTo -GrantedBy 'migration' -Reason 'access table copy: no longer in the old access list (ended, kept in the history)' -Actor $selfJob -ActorSource 'update' } `
                   -ReadGrants { Get-PimAccessGrantAll -ConnectionString $agCs } `
                   -ReadCopyWritten { Test-PimAccessGrantCopyWritten -ConnectionString $agCs } `
                   -MarkCopied { Set-PimAccessGrantCopyProof -ConnectionString $agCs -TenantId $agTid -Actor $selfJob }
        foreach ($l in @($mig.lines)) { Say "  Manager access ($When): $l" $(if ($mig.ok) { 'DarkGray' } else { 'Yellow' }) }
        $res.ok = [bool]$mig.ok; $res.done = [bool]$mig.done; $res.copied = [bool]$mig.done
        $script:PimAccessCopyWhy = $(if ($mig.done) { '' } else { 'the copy is not in step (see the lines above)' })
        # the transition's end signal (more than a day without a completed copy): said in the lines above, and in the report
        if ("$($mig.warning)".Trim()) { $res.warning = "$($mig.warning)"; $script:PimAccessCopyWhy = "$($mig.warning)"; $script:PimAccessCopyOverdue = $true }
        # The refusal of DIRECT writes to the table is checked (read only: Test-PimAccessGrantDenyInForce) and reported; it never holds an
        # update, whatever version runs (Invardia's ruling 2026-12-27; before, a Manager older than 3.1.107 waited for it). A
        # least-privilege updater cannot set it (Initialize-PimAccessGrantStore says 'not-applied'); an admin run does, once the right to
        # run the procedure is given and read back.
        if ($res.ok -and -not $CopyOnly) {
            $agDeny = Test-PimAccessGrantDenyInForce -Query { param($sql) @(Invoke-PimSqlQuery -ConnectionString $agCs -Sql $sql) }
            $res.denyVerified = [bool]$agDeny.ok
            $script:PimAccessRefusalAnswer = ''   # '' = fine, held, or its report is registered
            # SCHEMA-OWNER-1: kept for step 2g too (it makes the facts after this); recorded from the first run on
            # the database's own protection, on every update run: read only, kept in pim.Settings 'DatabaseCheck', never good when it is not read
            $agChk = Invoke-PimSqlStoreCheck -UpdateJob -ConnectionString $agCs -Query { param($c0, $sql) @(Invoke-PimSqlQuery -ConnectionString $agCs -Sql $sql) }
            foreach ($l in @($agChk.lines)) { Say "  $l" 'Yellow' }
            $script:PimAccessRefusalFact = Get-PimAccessRefusalSetupFact -Result $agDeny -Check $agChk
            # a schema owner alone has its own report (below, from the third run); anything else goes to Invardia at once, also when the schema
            # step of this run has put it right (its time is in 'found')
            $agSeen = @("$($agChk.found)" -split ' \| ' | Where-Object { $_ -match '^(\S+Z) .*(missing|off|changed|history|user|right|lacks|refused|unread): ' })[0]
            $agNew = $false; if ($agSeen -match '^(\S+Z) ') { try { $agNew = ([datetime]::UtcNow - [datetimeoffset]::Parse($matches[1], [Globalization.CultureInfo]::InvariantCulture).UtcDateTime).TotalHours -lt 6 } catch { $agNew = $true } }
            if ($agNew -or "$($agChk.problems)" -match '(^|; )(missing|off|changed|history|user|right|lacks|refused): ') {
                $agCr = Register-PimAccessRefusalReport -ConnectionString $agCs -Answer 'changed'
                Say "  Manager access ($When): WARNING the database is or was not as PIM made it -- to Invardia: $($agCr.reason)" 'Yellow'
            }
            if ($script:PimSetupFacts -is [System.Collections.IDictionary]) { foreach ($k in @($script:PimAccessRefusalFact.Keys)) { $script:PimSetupFacts[$k] = $script:PimAccessRefusalFact[$k] } }
            if ($script:PimSetupFacts -is [System.Collections.IDictionary]) { $script:PimSetupFacts['accessTableRefusal'] = $(if ($agDeny.ok -and "$($agChk.state)" -eq 'ok') { 'verified' } elseif ($agDeny.ok) { 'NOT verified: the database check is not ok' } else { "NOT verified: $($agDeny.reason)" }) }
            if (-not "$($script:PimAccessRefusalRun)") { $script:PimAccessRefusalRun = [guid]::NewGuid().ToString() }   # this update run: its checks count once
            if ($agDeny.ok) {
                # refused to PIM's own roles is not yet in force: nobody may be able to get past it (the check above), and that must have been read
                Say "  Manager access ($When): direct writes to the access table are refused ($($agDeny.how)): $($agDeny.reason)$(if ("$($agChk.state)" -eq 'ok') { "; in force ($($agChk.rights))" } else { '; NOT confirmed as in force, see the database check' })" $(if ("$($agChk.state)" -eq 'ok') { 'DarkGray' } else { 'Yellow' })
                # UPDATER-TWO-USERS-1: a yes to take the rights of an earlier user of this job away waits: the database job does it
                $agYes = $null; try { $agYes = Get-PimSqlOldUpdaterYes -ConnectionString $agCs } catch { $agYes = $null }
                if ($agYes -and @($agChk.oldUsers | ForEach-Object { "$($_.name)" }) -contains "$($agYes.name)") { Say "  Manager access ($When): $((Invoke-PimUpdaterAccessGrantDenyJob -Cs $agCs -When $When -Wait "waiting for the database job to take the rights of '$($agYes.name)' away, as $($agYes.by) said yes" -Still 'that is still not done').line)" 'Yellow' }
                # what this job may not see, the database job reads: the same starts and the same limit as for the refusal; never holds an update
                elseif ("$($agChk.problems)" -match '(^|; )waits: ') { Say "  Manager access ($When): $((Invoke-PimUpdaterAccessGrantDenyJob -Cs $agCs -When $When -Wait 'waiting for the database job to read what this job may not see' -Still 'that is still not read').line)" 'Yellow' }
                # the signed read procedure is an earlier version's (an older release was here in between): the database job writes this one's again
                elseif (Test-PimSqlAccessFactsBehind -ConnectionString $agCs -Query { param($c0, $sql) @(Invoke-PimSqlQuery -ConnectionString $agCs -Sql $sql) }) {
                    $agFj = Invoke-PimUpdaterAccessGrantDenyJob -Cs $agCs -When $When -Rights -Wait "the database's read procedure is an earlier version's or has no signature; waiting for the database job to write it again" -Still "that is still so"
                    Say "  Manager access ($When): $($agFj.line)" $(if ($agFj.started -or "$($agFj.state)" -eq 'running') { 'DarkGray' } else { 'Yellow' })
                }
                # a good read ends the count of runs that could not read it (not stored now = tried again with the run's outcome)
                $script:PimAccessRefusalAnswer = $(if ("$($agChk.state)" -in 'ok', 'found') { 'refused' } else { 'waits' })
                if ((Register-PimAccessRefusalReport -ConnectionString $agCs -Answer $script:PimAccessRefusalAnswer -RunId $script:PimAccessRefusalRun).done) { $script:PimAccessRefusalAnswer = '' }
            }
            else {
                # it never holds an update: said and reported
                # SCHEMA-OWNER-1: PIM's schema not owned by dbo yet = the admin database job hands it over; that never holds an update
                $agOwner = ($agDeny.ownerOk -is [bool] -and -not $agDeny.ownerOk)
                $agWhy = "direct writes to the access table are not verified refused for the web app ($($agDeny.reason))"
                Say "  Manager access ($When): $agWhy -- WARNING: the update goes on; $(if ($agOwner) { 'the database job puts that right' } else { 'the database job sets it when the right to run the procedure is there' })" 'Yellow'
                # this updater cannot apply the refusal itself: the admin database job does (three starts per release at once, then one a day)
                $agJob = Invoke-PimUpdaterAccessGrantDenyJob -Cs $agCs -When $When
                $res.denyJob = $agJob
                $res.reason = "$($agJob.line)"
                Say "  Manager access ($When): $($agJob.line)" 'Yellow'
                # ACCESS-UPGRADE-GAP-1: the table is new here and the refusal is being set for the first time = no finding yet
                $agMigRec = $null; try { $agMigRec = Get-PimSqlSettingRaw -ConnectionString $agCs -Name (Get-PimAccessGrantMigrationSettingName) } catch { $agMigRec = $null }
                if ($agOwner) {
                    $script:PimAccessRefusalAnswer = 'owner'
                    $agRr = Register-PimAccessRefusalReport -ConnectionString $agCs -Answer 'owner' -RunId $script:PimAccessRefusalRun
                    Say "  Manager access ($When): WARNING the database schema does not belong to dbo -- to Invardia: $($agRr.reason)" 'Yellow'
                    if ($agRr.done) { $script:PimAccessRefusalAnswer = '' }
                }
                elseif (Test-PimAccessRefusalFirstSetPending -MigrationRecord $agMigRec -DenyJob $agJob) {
                    Say "  Manager access ($When): the access table is new here and the refusal is set for the first time; checked again on the next run" 'DarkGray'
                }
                else {
                    $script:PimAccessRefusalAnswer = $(if ("$($agDeny.answer)" -eq 'allowed') { 'allowed' } else { 'unread' })
                    $agRr = Register-PimAccessRefusalReport -ConnectionString $agCs -Answer $script:PimAccessRefusalAnswer -RunId $script:PimAccessRefusalRun
                    Say "  Manager access ($When): $(if ($script:PimAccessRefusalAnswer -eq 'allowed') { 'WARNING the refusal is missing' } else { 'WARNING the refusal could not be read' }) -- reported to Invardia: $($agRr.reason)" 'Yellow'
                    if ($agRr.done) { $script:PimAccessRefusalAnswer = '' }
                }
            }
        }
    } catch { Say "  Manager access ($When) not copied: $((("$($_.Exception.Message)") -split "`n")[0])" 'Yellow' }
    finally {
        if ($script:PimAccessCopyWhy -and (Get-Command Register-PimAccessCopyReport -ErrorAction SilentlyContinue)) {
            $agRep = Register-PimAccessCopyReport -ConnectionString $agCs -Overdue $script:PimAccessCopyOverdue
            Say "  Manager access ($When): WARNING $($script:PimAccessCopyWhy) -- reported to Invardia: $($agRep.reason)" 'Yellow'
            if ($agRep.done) { $script:PimAccessCopyWhy = '' }
        }
    }
    return $res
}
function Invoke-PimUpdaterFirstAdminTrimStep {
    try {
        $faCs = ''; try { $faCs = "$(Get-PimSqlConnectionString)" } catch { $faCs = '' }
        $faRec = $null; try { if ($faCs.Trim()) { $faRec = Get-PimSqlSetting -ConnectionString $faCs -Name 'InstallNames' } } catch { $faRec = $null }
        $faJobName = Get-PimDbInitJobName -ManagerApp $managerApp -Record $faRec
        $faArm = { param($m, $p, $b) if ($null -ne $b) { Invoke-PimArm -Method $m -Path $p -Body $b } else { Invoke-PimArm -Method $m -Path $p } }
        $faJob = Invoke-PimFirstAdminArmGet -Arm $faArm -Path "/subscriptions/$sub/resourceGroups/$rg/providers/Microsoft.App/jobs/$faJobName`?api-version=2025-01-01"
        $faVault = ''
        if ($faJob) { $faVault = "$(@(@(@($faJob.properties.template.containers)[0].env) | Where-Object { $_ -and "$($_.name)" -ceq (Get-PimFirstAdminVaultEnvName) }) | Select-Object -First 1 | ForEach-Object { $_.value })".Trim() }
        if ($faVault) {
            $faT = Invoke-PimFirstAdminGrantTrim -Arm $faArm -VaultId $faVault
            foreach ($l in @($faT.lines)) { Say ("converge: " + $l) $(if ($faT.removed) { 'Cyan' } elseif ($faT.ok) { 'DarkGray' } else { 'Yellow' }) }
            if ($script:PimSetupFacts -is [System.Collections.IDictionary]) { $script:PimSetupFacts['firstAdminGrant'] = $(if ($faT.secretPresent) { 'secret-pending' } elseif ($faT.reported) { 'reported' } elseif ($faT.removed) { 'removed' } else { 'none' }) }
        }
    } catch { Say "  the first-SuperAdmin secret's role was not checked (the update is unaffected): $($_.Exception.Message)" 'Yellow' }
}
function Invoke-PimUpdaterWebTrimStep {
    param([string]$When = 'update')
    if ($script:PimWebTrimRan) { return }
    $script:PimWebTrimRan = $true
    try {
        $wtCs = ''; try { $wtCs = "$(Get-PimSqlConnectionString)" } catch { $wtCs = '' }
        $wtMe = Get-PimWebTrimTokenFacts -Token $(try { "$(Get-PimRestToken -Resource 'graph')" } catch { '' })
        $wtArm = { param($m, $p, $b) if ($null -ne $b) { Invoke-PimArm -Method $m -Path $p -Body $b } else { Invoke-PimArm -Method $m -Path $p } }
        $wtGraph = { param($m, $p, $b) if ($null -ne $b) { Invoke-PimGraph -Method $m -Path $p -Body $b } else { Invoke-PimGraph -Method $m -Path $p } }
        $wtStore = $null; $wtQueue = $null; $wtFix = $null; $wtAi = $null
        # DATA-PIM-003: the alert recipients of the safety knob come from the store (pim.Setting 'AlertRecipient'), never the environment
        $wtTo = @()
        if ($wtCs.Trim() -and (Get-Command Get-PimGovernedSettingValue -ErrorAction SilentlyContinue)) { try { $wtTo = @(@(Get-PimGovernedSettingValue -Key 'AlertRecipient' -ConnectionString $wtCs -MaxAgeSeconds 0) | ForEach-Object { "$_".Trim() } | Where-Object { $_ }) } catch { $wtTo = @() } }
        if ($wtCs.Trim()) {
            $wtStore = { param($op, $name, $value)
                if ($op -eq 'get') { return (Get-PimSqlSetting -ConnectionString $wtCs -Name $name) }
                if ($op -eq 'set') { Set-PimSqlSetting -ConnectionString $wtCs -Name $name -ValueJson (ConvertTo-Json -InputObject $value -Depth 8 -Compress) } }
            # the admins = the alert recipients (pim.Settings 'Alerting', kept to the SuperAdmins by the converge step 2d)
            try { $al = Get-PimSqlSetting -ConnectionString $wtCs -Name 'Alerting'; foreach ($x in @($al.recipients)) { if ("$x".Trim() -and $wtTo -notcontains "$x".Trim()) { $wtTo += "$x".Trim() } } } catch { }
            # the AI chat state decides whether Cognitive Services OpenAI User is approved; unread = that role is KEPT
            try {
                $ac = Get-PimSqlSetting -ConnectionString $wtCs -Name 'AiChat'; if ($ac -is [string]) { $ac = $(if ("$ac".Trim()) { $ac | ConvertFrom-Json } else { $null }) }
                $acOn = $false; $acHost = ''
                if ($ac) { $acOn = ("$($ac.enabled)" -match '^(?i:true|1)$'); try { $acHost = ([uri]"$($ac.endpoint)".Trim()).Host } catch { $acHost = '' } }
                $wtAi = @{ known = $true; enabled = $acOn; host = $acHost }
            } catch { $wtAi = $null }
            # the admin mail: ONE queued notify request, committed at once; the ENGINE sends it as its own identity (this job
            # holds no mail right and gets none)
            $wtQueue = { param($pl)
                $ch = New-PimChange -Entity 'PIM-Action-NotifyMail' -Key ('alert-notice|web-identity-trim|' + [guid]::NewGuid().ToString('N').Substring(0, 8)) -Op 'Update' -Payload ([pscustomobject]$pl) `
                          -By "$selfJob" -Kind 'Action' -Origin 'Authorised' -Justification "mail 'alert-notice' (web-identity-trim) raised by the update run; the engine sends it"
                Add-PimSqlQueueChange -ConnectionString $wtCs -Change $ch
                $cm = @(Set-PimSqlQueueCommitted -ConnectionString $wtCs -Ids @("$($ch.id)") -By "$selfJob")
                if (@($cm | Where-Object { $_.committed }).Count) { return @{ queued = $true; id = "$($ch.id)"; reason = '' } }
                return @{ queued = $false; id = "$($ch.id)"; reason = "queued as $($ch.id) but not committed ($(@($cm | ForEach-Object { $_.reason }) -join '; '))" } }
            # ONE fix request per item: the register-once / sent-once run report the engine's uplink sends (PIM-JobLanes.ps1)
            $wtFix = { param($part, $code)
                Register-PimTrustStaleReport -Job (Get-PimWebTrimFixJob) -Part $part -Code $code -SinceUtc '' `
                    -GetSetting { param($n) Get-PimSqlSettingRaw -ConnectionString $wtCs -Name $n } `
                    -SetSetting { param($n, $v) Set-PimSqlSetting -ConnectionString $wtCs -Name $n -ValueJson (ConvertTo-Json -InputObject $v -Depth 6 -Compress) } }
        }
        $wtVer = ''; try { $wtVer = "$(Get-Content -LiteralPath (Join-Path $solRoot 'VERSION') -Raw -ErrorAction Stop)".Trim() } catch { $wtVer = '' }
        $wtName = 'id-pim-web'; try { $wtName = "$((Get-PimInstallIdentityNames).web)" } catch { }
        # the database half (REPORT ONLY): ONE scalar as this job's own database user -- the signed READ procedures it already
        # holds EXECUTE on ([pimsupport].[usp_SupportState], [pim].[usp_AccessFacts]); no security statement is ever sent here
        $wtSql = $null; if ($wtCs.Trim()) { $wtSql = { param($q, $p) if ($p -and $p.Count) { Invoke-PimSqlScalar -ConnectionString $wtCs -Sql $q -Parameters $p } else { Invoke-PimSqlScalar -ConnectionString $wtCs -Sql $q } } }
        $wtSupApp = ''; try { if ($scRun) { $wtSupApp = "$($scRun.appId)".Trim() } } catch { $wtSupApp = '' }
        $wtUsers = @(); try { $wtUsers = @(Get-PimWebTrimCandidateUsers -NameMap (Get-PimSqlAccessInstallNameMap) -IdentityNames @((Get-PimInstallIdentityNames).Values) -RoleWords @((Get-PimRightsIdentityCatalog) | ForEach-Object { $_.role; $_.codeRole })) } catch { $wtUsers = @() }
        $r = Invoke-PimWebIdentityTrim -Arm $wtArm -Graph $wtGraph -SubscriptionId $sub -ResourceGroup $rg -ManagerApp $managerApp -Mode "$($env:PIM_WEB_TRIM)" `
                 -Version $wtVer -UpdaterObjectId "$($wtMe.oid)" -UpdaterGraphRoles @($wtMe.roles) -AiChat $wtAi -Store $wtStore -QueueMail $wtQueue -FixRequest $wtFix `
                 -Recipients $wtTo -WebName $wtName -AcaApi $script:PimAcaApi -SqlScalar $wtSql -SupportAppId $wtSupApp -CandidateUsers $wtUsers
        $script:PimWebTrimResult = $r
        foreach ($l in @($r.lines)) { Say ("converge: " + $l.text) $(switch ($l.level) { 'changed' { 'Cyan' } 'warn' { 'Yellow' } default { 'DarkGray' } }) }
        Say ("web identity ($When): $($r.detail)") $(if ([int]$r.warnings) { 'Yellow' } elseif (@($r.removed).Count) { 'Cyan' } else { 'DarkGray' })
        # the run record (UpdateState.setupFacts, written by the outcome after this step): state + what was removed / reported
        if ($script:PimSetupFacts -is [System.Collections.IDictionary]) {
            $script:PimSetupFacts['webIdentityTrim'] = "$($r.state)"
            $script:PimSetupFacts['webIdentityTrimDetail'] = ("$($r.detail)" + $(if (@($r.removed).Count) { '; removed: ' + (@($r.removed | ForEach-Object { $_.text }) -join ' | ') }) + $(if (@($r.reported).Count) { '; reported: ' + (@($r.reported | ForEach-Object { $_.text }) -join ' | ') }))
        }
    } catch { Say "  web identity not trimmed (the update is unaffected): $($_.Exception.Message)" 'Yellow' }
    # ---- 2h-ter. FIRST-SUPERADMIN-1 (A): the role on the used first-SuperAdmin secret (removals only; its own function below)
    Invoke-PimUpdaterFirstAdminTrimStep
    # ---- 2h-bis. SECAUDIT-1a 4a (framework, owner-decided; REQUIREMENTS 104.8) -- THE SUPPORT APP'S LEGACY STANDING db_owner ----
    # Right after the trim found it ('held': db_owner outside any open support session): the DATABASE JOB removes it, as its
    # own identity (the SQL admin group) -- this updater cannot (pim_updater + db_ddladmin) and sends no security statement.
    # A removal waits for the run end (framework 8.18): the job is started for THIS STEP ALONE (SUPPORT-STEP-ONLY-1: no other
    # step of the job runs, whatever its settings ask for), only on this release, only on an
    # identity read back as a member of the SQL admin group, and only when no PIM job runs. The job checks both proofs (P1 the
    # read-only user, P2 one JIT open / close by the job here) and an open session itself, inside the one batch that drops
    # the membership. Read back here through the signed state procedure; ONE note to Invardia; quiet after it. Every line
    # is internal (INFO); never a mail, never a failed update. PIM_SUPPORT_LEGACY_OWNER=off on this job switches it off.
    try {
        $slCs = ''; try { $slCs = "$(Get-PimSqlConnectionString)" } catch { $slCs = '' }
        $slOwner = ''; $slApp = ''
        if ($script:PimWebTrimResult -and $script:PimWebTrimResult.sql) { $slOwner = "$($script:PimWebTrimResult.sql.supportOwner)"; $slApp = "$($script:PimWebTrimResult.sql.supportAppId)" }
        if (-not $slApp) { try { if ($scRun) { $slApp = "$($scRun.appId)".Trim() } } catch { $slApp = '' } }
        $slGet = $null; $slSet = $null; $slState = $null; $slFix = $null
        if ($slCs.Trim()) {
            $slGet = { param($n) Get-PimSqlSetting -ConnectionString $slCs -Name $n }
            $slSet = { param($n, $v) Set-PimSqlSetting -ConnectionString $slCs -Name $n -ValueJson (ConvertTo-Json -InputObject $v -Depth 6 -Compress) }
            # the updater's own read: the SIGNED state procedure it holds EXECUTE on (no security statement)
            $slState = { ConvertFrom-PimSupportConsentState (Invoke-PimSqlScalar -ConnectionString $slCs -Sql 'EXEC [pimsupport].[usp_SupportState];') }
            $slFix = { param($part, $code, $since)
                Register-PimTrustStaleReport -Job (Get-PimSupportLegacyOwnerFixJob) -Part $part -Code $code -SinceUtc "$since" `
                    -GetSetting { param($n) Get-PimSqlSettingRaw -ConnectionString $slCs -Name $n } `
                    -SetSetting { param($n, $v) Set-PimSqlSetting -ConnectionString $slCs -Name $n -ValueJson (ConvertTo-Json -InputObject $v -Depth 6 -Compress) } }
        }
        $slArm = { param($m, $p, $b) if ($null -ne $b) { Invoke-PimArm -Method $m -Path $p -Body $b } else { Invoke-PimArm -Method $m -Path $p } }
        $slJob = 'ca-pim-dbinit'
        try { $slRec = $null; if ($slCs.Trim()) { $slRec = Get-PimSqlSetting -ConnectionString $slCs -Name 'InstallNames' }; $slJob = Get-PimDbInitJobName -ManagerApp $managerApp -Record $slRec } catch { $slJob = 'ca-pim-dbinit' }
        # the gates of every full database job run the updater starts: on THIS release, its identity a member, no PIM job running
        $slGate = { Get-PimUpdaterDbInitStartGate -JobName $slJob -Cs $slCs }
        $slVer = ''; try { $slVer = "$(Get-Content -LiteralPath (Join-Path $solRoot 'VERSION') -Raw -ErrorAction Stop)".Trim() } catch { $slVer = '' }
        $slPersonWord = "$($env:PIM_SUPPORT_LEGACY_OWNER)".Trim().ToLowerInvariant()   # the person's own setting on this job, read ONCE for the whole step
        $slRun = { param($appId)
            Invoke-PimSupportLegacyOwnerJobRun -Arm $slArm -SubscriptionId $sub -ResourceGroup $rg -JobName $slJob -AppId $appId -TakeBack:($slPersonWord -ceq 'remove') -Version $slVer -JobTag { param($jb) Get-PimAcaImageTag -Resource $jb } `
                -SetEnv { param($s, $g, $j, $v) Set-PimAcaJobEnvValues -SubscriptionId $s -ResourceGroup $g -JobName $j -Values $v } `
                -Start { param($s, $g, $j) Start-PimAcaJobExecution -SubscriptionId $s -ResourceGroup $g -Name $j } }
        # SUPPORT-STEP-ONLY-1: every full run takes a left-over start for this step alone off the job, also when nothing is started
        $slLeft = Clear-PimSupportLegacyOwnerOnly -Arm $slArm -SubscriptionId $sub -ResourceGroup $rg -JobName $slJob -SetEnv { param($s, $g, $j, $v) Set-PimAcaJobEnvValues -SubscriptionId $s -ResourceGroup $g -JobName $j -Values $v }
        if ($slLeft.reason) { Say "  database job: $($slLeft.reason)" 'DarkGray' }
        $sl = Invoke-PimSupportLegacyOwnerUpdaterStep -SupportOwner $slOwner -SupportAppId $slApp -ReadState $slState -GetSetting $slGet -SetSetting $slSet `
                  -Gate $slGate -RunJob $slRun -FixRequest $slFix -Mode $slPersonWord
        foreach ($l in @($sl.lines)) { Say ("converge: " + $l.text) $(if ($l.level -eq 'changed') { 'Cyan' } else { 'DarkGray' }) }
        if ($script:PimSetupFacts -is [System.Collections.IDictionary]) { $script:PimSetupFacts['supportLegacyOwner'] = "$($sl.state)" }
    } catch { Say "  support db_owner not checked (the update is unaffected): $($_.Exception.Message)" 'DarkGray' }
}

# 🔴 2026-09-18 (§71.43) -- THE STORE IS NEEDED BEFORE THE FIRST EXIT PATH, NOT ONLY AT THE SCHEMA STEP.
# Every refusal below (no resource group, a ring with no source, nothing approved, a refused downgrade)
# now RECORDS what it decided into pim.Settings so the Manager can show this environment's ring -- and
# those are exactly the runs an operator most needs to see. Without the store resolved here they would
# all have recorded nothing.
# 🪤 Idempotent, and deliberately called again at the schema step: neither phase may depend on the
# other's ordering. One implementation (PIM-UpdateSource.ps1), two call sites.
[void](Use-PimUpdaterStoreEnv)

$sub        = "$($env:PIM_SubscriptionId)".Trim()
$rg         = "$($env:PIM_ResourceGroup)".Trim()
$managerApp = $(if ("$($env:PIM_ManagerApp)".Trim()) { "$($env:PIM_ManagerApp)".Trim() } else { 'ca-pim-manager' })
# JOB-RENAME (3.0.68): the variable first (Rename-PimJobs.ps1 switches it), then -- for the updater ITSELF -- the name Azure
# gives the running job (CONTAINER_APP_JOB_NAME), then the install resolver (the record, else today's name). Never a bare
# literal: an install whose jobs were renamed must not have the updater roll / record the old, disabled job.
$tickJob    = $(if ("$($env:PIM_TickJobName)".Trim()) { "$($env:PIM_TickJobName)".Trim() } else { try { Get-PimInstallName -Role engine } catch { 'ca-pim-tick' } })
$selfJob    = $(if ("$($env:PIM_UpdateJobName)".Trim()) { "$($env:PIM_UpdateJobName)".Trim() } elseif ("$($env:CONTAINER_APP_JOB_NAME)".Trim() -and (Test-PimInstallNameIsRole -Role updater -Name "$($env:CONTAINER_APP_JOB_NAME)".Trim())) { "$($env:CONTAINER_APP_JOB_NAME)".Trim() } else { try { Get-PimInstallName -Role updater } catch { 'ca-pim-update' } })
$targetImg  = "$($env:PIM_UPDATE_TARGET_IMAGE)".Trim()   # e.g. acr.azurecr.io/pim-manager:2.4.295
$container  = $(if ("$($env:PIM_ManagerContainerName)".Trim()) { "$($env:PIM_ManagerContainerName)".Trim() } else { '' })
# The JOBS and the Manager use the same configured container name ('' = the single container). The retired sign-in front's
# two-container revision is not supported any more (SECURE-WEB-1 ONE STANDARD (a)): the Manager app runs ONE container.
$jobContainer = $container

Say "environment $rg (subscription $sub)" 'Cyan'

# ---- §56.6 TELEMETRY -- one record per run, on EVERY exit path ---------------------------------
# 🔑 "so i can see if customer has issues or specific build is not updating" is two queries: is THIS
# customer stuck, and is THIS BUILD failing everywhere. The second cannot be backfilled -- telemetry
# added at customer 80 says nothing about the first 79 -- which is why it ships now, at three.
# 🔴 IT MUST NEVER AFFECT THE UPDATE. Send-PimUpdateTelemetry never throws and is bounded; a
# reporting feature that could stop updates across the fleet would be strictly worse than no
# reporting at all. Silent no-op when PIM_TELEMETRY_URL is unset.
# 🪤 REPORTED FROM A trap-STYLE HELPER CALLED AT EVERY EXIT, not just the happy path. A telemetry
# record written only when the run succeeds answers neither question -- "stuck" and "failing" are
# precisely the runs that end early.
$script:PimUpdateStartedUtc = [datetime]::UtcNow
$script:PimTelemetrySent    = $false
# UPDATE-STOP-IS-SAID-1: an error nobody expected ends this run, and it is written down and shown as a failed update like every other
# failure (the page and Invardia read the recorded outcome; without one the page went on saying what the night before had said).
trap {
    $stopWhy = (("$($_.Exception.Message)") -split "`n")[0]
    try { Say "the update stopped on an error: $stopWhy" 'Red'; if ("$($_.InvocationInfo.PositionMessage)") { Say "  $(("$($_.InvocationInfo.PositionMessage)" -split "`n")[0])" 'DarkGray' } } catch { }
    if (Get-Command Send-PimUpdateOutcome -ErrorAction SilentlyContinue) {
        try { Send-PimUpdateOutcome -Action 'failed' -Outcome 'failed' -ToVersion $(if ($plan) { "$($plan.version)" } else { '' }) -ErrorText "the update stopped on an error: $stopWhy" } catch { Say "  it could not be written down: $($_.Exception.Message)" 'Yellow' }
    }
    exit 1
}
# §71.43 -- what the ring said THIS run, and what was running when it started. Filled in as the run
# learns them; both start empty so a run that exits before reading the channel records '' rather than a
# value carried over from something else.
$script:PimRingApproved       = ''
$script:PimRingApprovedReason = ''
$script:PimRunningVersion     = ''
$script:PimSqlAccessVerdict   = $null   # §33.0 SqlAccess: set by the access converge (schema step); $null = carry the last one
$script:PimSignInLayer        = $null   # framework 8.17 SignIn: read from the Manager app below; $null = carry the last one
$script:PimSetupFacts = $null           # FLEET-SETUPSTEPS: the one-time steps' facts (converge step 2g); $null = carry the last one
$script:PimAccessRefusalFact = $null    # SCHEMA-OWNER-1: database check 3 as the access step read it (-> setupFacts dbCheck3 in 2g)
$script:PimTokenDenyResult = $null      # TOKEN-DENY-EVERY-RUN-1: the schema step's token-table DENY read-back (-> setupFacts tokenDeny in 2g)
$script:PimEnginePermissionCheck = $null # 95.2i: the engine's rights for this version (converge step 2d-perm); $null = carry the last one
$script:PimBuildPoolState = $null        # BUILDPOOL-11G: the build pool as read this run; $null = carry the last one
$script:PimBuildPoolNone  = -not "$($env:PIM_ACR_AGENT_POOL)".Trim()   # no pool (a public install): no BuildPool recorded at all
# OPEN-13 / framework 8.8 UPDATE-TRACK: this run's stage tracker ($null until the update decision starts -- the earlier exits
# report no run) and whether the Manager roll rolled back (the run then ends rollback -> done "rolled back").
$script:PimUpdTrack           = $null
$script:PimUpdTrackRolledBack = $false
function Set-PimUpdTrackStage {
    # BEST EFFORT: a stage report never fails, delays or changes the update (PIM-UpdateTrack.ps1 never throws; this guards it too).
    param([string]$Stage, [string]$Message = '', [ValidateSet('', 'ok', 'warning', 'skipped')][string]$Close = '')
    if (-not $script:PimUpdTrack) { return }
    try {
        if ($Close) { [void](Close-PimUpdateTrackStage -Track $script:PimUpdTrack -State $Close -Message $Message) }
        else { [void](Start-PimUpdateTrackStage -Track $script:PimUpdTrack -Stage $Stage -Message $Message) }
    } catch { }
}
function Get-PimUpdTrackFromVersion {
    # the version the run starts from: what the Manager runs, else what this job last built ('' = the run is not reported)
    $v = "$($script:PimRunningVersion)".Trim(); if (-not $v) { $v = "$($env:PIM_UPDATE_LAST_BUILT)".Trim() }
    return $v
}
# ---- BUILD-TRANSIENT-1 (2026-11-17) -- A BUILD THAT FAILED ON A PASSING REGISTRY FAULT SAYS SO, AND IS RETRIED ----------------
# A build that failed on a passing registry fault (push or not: $Build.transientCause, Invoke-PimAcrRestBuildWithRetry) says
# so to Invardia (TRANSIENT-RETRY-1: New-PimUpdateBuildRetryInfo, recorded in UpdateState 'retry', sent on the run report),
# and the next 15-minute update run retries it (Get-PimUpdateRetryDecision); the 3rd failing attempt says it will not retry.
# Nothing rolls: the running version stays. Any other build failure gets no statement ($null) -- reported exactly as before.
# Returns @{ info = <statement | $null>; suffix = <text for the error line | ''> }. Never throws.
function Get-PimUpdaterBuildRetryStatement {
    param([object]$Build, [string]$TargetVersion)
    $out = @{ info = $null; suffix = '' }
    try {
        if (-not "$($Build.transientCause)".Trim()) { return $out }
        $btPrev = $null; try { $btCs = Get-PimUpdaterStoreCsHealed; if ("$btCs".Trim()) { $btPrev = Read-PimUpdateState -ConnectionString $btCs } } catch { $btPrev = $null }
        $btHealthy = $null
        try {
            # the running Manager: healthy = an active revision the platform does not report as Failed / Degraded (read only)
            $btRev = Get-PimAcaActiveRevision -SubscriptionId $sub -ResourceGroup $rg -Name $managerApp
            if ($btRev) { $btHealthy = [bool]("$($btRev.properties.runningState)" -notmatch '(?i)^(Failed|Degraded)$') } else { $btHealthy = $false }
        } catch { $btHealthy = $null }
        $btQuick = [bool]($unNightly -and $unEnabled)
        $btInfo = New-PimUpdateBuildRetryInfo -Previous $btPrev -Cause "$($Build.transientCause)" -TargetVersion $TargetVersion `
                      -PriorVersion "$($script:PimRunningVersion)" -PriorHealthy $btHealthy -QuickRuns $btQuick
        $out.info = $btInfo
        $btMax = Get-PimUpdateBuildRetryMaxAttempts
        if ($btInfo.willRetry) {
            Say "  a passing registry fault ($($btInfo.cause)), attempt $($btInfo.attempt) of $btMax -- the next update run builds again; $($script:PimRunningVersion) keeps running" 'Yellow'
            if (-not "$($Build.pushFault)".Trim()) { $out.suffix = " -- the next update run builds again (attempt $($btInfo.attempt) of $btMax)" }
        } elseif (-not $btQuick) {
            Say "  a passing registry fault ($($btInfo.cause)) -- this install has no 15-minute update runs, so it is reported as a failed update (the nightly run builds again)" 'Red'
        } else {
            Say "  a passing registry fault ($($btInfo.cause)), attempt $($btInfo.attempt) of $btMax -- no more quick retries; reported as a failed update (the nightly run tries again)" 'Red'
            $out.suffix = " (attempt $($btInfo.attempt) of $btMax, no more quick retries)"
        }
    } catch { Say "  the retry statement could not be built ($((("$($_.Exception.Message)") -split "`n")[0])) -- reported as a failed build" 'DarkGray' }
    return $out
}

function Send-PimUpdateOutcome {
    param(
        [ValidateSet('none','built','rolled','schema','failed')][string]$Action = 'none',
        # 2026-10-09: 'ahead' (runs a newer version than its ring approves -- healthy, nothing changed) and 'attention'
        # (stopped on an operator decision, e.g. the replay watermark's ring is unknown) are recorded as such in the
        # environment's own state, so the Manager never paints them as a failed update.
        # 100.69: 'waiting' = an Invardia run before the engine claimed the install key (exit 0, not a failure).
        [ValidateSet('ok','failed','skipped','ahead','attention','waiting')][string]$Outcome = 'ok',
        [string]$ToVersion, [string]$ErrorText,
        # 100.69: the vendor-telemetry outcome when it must differ from the default mapping (the no-key warning is
        # 'attention' in the Manager but never a FAILED record at Invardia: it is not a product failure).
        [ValidateSet('','ok','failed','skipped')][string]$TelemetryOutcome = '',
        [AllowEmptyString()][string]$WaitingSinceUtc = '',
        # BUILD-TRANSIENT-1: Invardia's TRANSIENT-RETRY-1 statement of a build that failed on a passing registry fault
        # (New-PimUpdateBuildRetryInfo) -- recorded in UpdateState as 'retry', which the uplink sends on the run report.
        [AllowNull()][object]$Retry = $null,
        # A PARTIAL roll (the Manager rolled, a job stayed on the previous build): recorded with its try counter
        # (New-PimUpdateRollRetryInfo, UpdateState 'rollRetry') so the next 15-minute run rolls again, at most 3 times per release.
        [switch]$PartialRoll,
        # 'image-proof': a 'waiting' run that left the approved release unfinished while the shared image job proves an image
        # (UpdateState waitReason) -- said in its own words on the Updates page, never as the install key.
        [ValidateSet('', 'image-proof')][string]$WaitReason = ''
    )
    # SCHEMA-QUIESCE-818: every exit path records its outcome HERE, so the hold on the scheduled jobs is lifted here too.
    Clear-PimUpdaterSchemaHold
    # UPDATE-NOW 2(a): a forced update that rolled queues its own full run at the end; every other end gives the emptied queue back
    if ($script:PimForceEmptied -and -not ($roll -and $roll.rolled -and $roll.healthy)) { $fqCs = ''; try { $fqCs = "$(Get-PimUpdaterStoreCsHealed)" } catch { $fqCs = '' }; Restore-PimUpdaterForceQueue -Cs $fqCs }
    # UPDATES-SWITCH-WORKS-1: this run ended (healthy, failed or rolled back): the update it had begun is over
    if ($script:PimUpdateBegunOwn -and "$($script:PimUpdateBegun)") {
        try { Set-PimSqlSetting -ConnectionString (Get-PimUpdaterStoreCsHealed) -Name 'UpdateBegun' -ValueJson '{"version":"","atUtc":""}'; $script:PimUpdateBegun = '' }
        catch { Say "update: its start mark could not be cleared ($((("$($_.Exception.Message)") -split "`n")[0])) -- it is ignored after 48 hours" 'DarkGray' }
    }
    # ...a run the switch kept on its version rolled nothing (a quiet night is recorded as 'rolled' -- here that would read as an update)
    if ($script:PimUpdatesSwitch -and $Action -eq 'rolled' -and $Outcome -eq 'ok' -and -not ($roll -and $roll.rolled)) { $Action = 'none' }
    # ...and an installation whose switches could not be read two recorded runs in a row needs a look (the first time: no alert)
    if ($script:PimUpdatesSwitch -and "$($script:PimUpdatesSwitch.reason)" -eq 'unreadable' -and $script:PimUpdatesSwitch['repeat'] -and $Outcome -eq 'ok') { $Outcome = 'attention'; $ErrorText = "$($script:PimUpdatesSwitch.line)" }
    # UPDATE-WAY-BACK-1: a run that put the version before back, or could not, says so; so does one that left out a version that broke here
    if (-not $script:PimTelemetrySent) {
        if ($script:PimWayBack -and $Outcome -eq 'ok') {
            $wbW = $script:PimWayBack; $ErrorText = "Version $($wbW.from) of PIM Manager stopped working here, and version $($wbW.to) was put back. " +
                $(if ((Get-PimUpdateCodeVersion $wbW.to) -and (Compare-PimUpdateNowVersion -A (Get-PimUpdateCodeVersion $wbW.to) -B '3.1.121') -ge 0) { "Version $($wbW.from) is not installed again by itself; the next newer version is." }
                  else { "Version $($wbW.to) does not remember this, so it tries version $($wbW.from) again at its next update, normally the next night." })
            [void](Save-PimUpdaterBroken -Set @{ retry = $false; triedUtc = [datetime]::UtcNow.ToString('o') })
            $Outcome = 'attention'; $script:PimUpdTrackRolledBack = $true; Say $ErrorText 'Yellow'   # at Invardia this run ends as a way back, not as an update
            Send-PimUpdaterNotice -Key "$($wbW.from)|$($wbW.to)|back" -Title "PIM Manager went back to version $($wbW.to)" -Detail $ErrorText -Result 'ok'
        } elseif ($script:PimWayBack -and $Outcome -eq 'failed' -and $roll -and $roll.rolled -and $roll.healthy) {
            # the page works again on the version before; a part that stayed behind is moved by the next run (retry stays on)
            $ErrorText = "Version $($script:PimWayBack.from) of PIM Manager stopped working here, and version $($script:PimWayBack.to) was put back, but not on every part: $ErrorText"
        } elseif ($script:PimWayBack -and $Outcome -eq 'failed') {
            $ErrorText = "$ErrorText -- " + (Stop-PimUpdaterNoWayBack -Version "$($script:PimWayBack.to)" -Why ((("$ErrorText") -split "`n")[0]) -Retry $true -Sequence ([int]$script:PimWayBack.sequence))
        } elseif ($script:PimBrokenHold -and $Outcome -in 'ok', 'ahead') {
            $Outcome = 'attention'; $ErrorText = "$($script:PimBrokenHold.text)"
            if ((Read-PimUpdaterBroken).retry) { [void](Save-PimUpdaterBroken -Set @{ retry = $false }) }
        }
        elseif ($Outcome -eq 'ok' -and "$($script:PimRunningVersion)") {
            # the version that had stopped working here works again
            $wbR = Read-PimUpdaterBroken; $wbNow = Get-PimUpdateCodeVersion (ConvertTo-PimUpdateStateVersion $(if ($Action -eq 'rolled' -and "$ToVersion") { "$ToVersion" } else { "$($script:PimRunningVersion)" }))
            $wbWas = Get-PimUpdateCodeVersion $wbR.version   # or a newer one runs now: the note is over
            if ($wbR.read -and $wbR.version -and $wbNow -and $wbWas -and (Compare-PimUpdateNowVersion -A $wbNow -B $wbWas) -ge 0) { [void](Save-PimUpdaterBroken -Set @{ version = ''; sequence = 0; wentBackTo = ''; why = ''; retry = $false; noticeKey = '' }) }
        }
    }
    # SHARED-IMAGE-JOB-ADOPT-1: the mid-roll marker this run set before the Manager roll is cleared HERE -- every exit path after
    # the roll (healthy, rolled back, a job left behind) comes here. Two exceptions ($script:PimIuPhaseHold): the healthy path
    # holds it until its revision clean-up is done (cleared at the end of the run), and a run that could not write the code
    # version tags leaves it on (the shared job would build the code an old tag names) until the next check has written them.
    # Only set with the adoption on; never fails the run.
    if ($script:PimIuPhaseSet -and -not $script:PimIuPhaseHold) {
        $script:PimIuPhaseSet = $false
        try { $iuClr = Set-PimIuUpdaterPhase -SubscriptionId $sub -ResourceGroup $rg -JobName $selfJob -Phase 'idle'; Say "shared image update: mid-roll marker cleared -- $($iuClr.detail)" $(if ($iuClr.ok) { 'DarkGray' } else { 'Yellow' }) } catch { Say 'shared image update: mid-roll marker not cleared -- the next check clears it' 'Yellow' }
    }
    if ($script:PimTelemetrySent) { return }        # one record per run, never two
    $script:PimTelemetrySent = $true
    try {   # UPDATE-GOES-ON-1: up to the end of this function, for the note of this run
    # SETTINGS-WRITE-FAILED-1: the version works, a later write of its settings does not
    $sntT = $(if ($roll -is [hashtable] -and "$($roll['settingsNotTaken'])") { "$($roll['settingsNotTaken'])" } elseif (-not ($roll -and $roll.rolled)) { "$($script:PimSettingsNotTaken)" } else { '' })
    if ($sntT -and $Outcome -in 'ok', 'ahead') { Say $sntT 'Yellow'; $Outcome = 'attention'; $ErrorText = $sntT }
    # UPDATE-REALLY-SERVES-1: a run that moved nothing is not "good" either while the newest version does not answer
    if ($Outcome -in 'ok', 'ahead' -and $Action -ne 'rolled' -and "$managerApp" -and "$sub" -and "$rg") {
        $osv = Wait-PimAcaRevisionReady -SubscriptionId $sub -ResourceGroup $rg -Name $managerApp
        if (-not $osv.ready) {
            Say "PIM Manager: $($osv.detail)" 'Red'
            $Outcome = $(if ($osv.read) { 'failed' } else { 'attention' }); $ErrorText = "PIM Manager: $($osv.detail)"
        }
    }
    # PRIVATE-NO-TLS-INSPECT-1 (framework point 2): an error that shows a firewall inspecting or dropping TLS (an EOF / reset
    # in a TLS call, a certificate not from a public authority) is said as that, with the source subnet and its hosts --
    # never only the bare error. The updater runs in the Container Apps subnet: its own hosts are probed once (TLS handshake
    # only) to name the inspected ones; a failed image build names the build pool subnet. Every exit path comes here.
    # Never changes the outcome and never throws.
    if ("$ErrorText".Trim() -and (Get-Command Get-PimTlsInspectionNote -ErrorAction SilentlyContinue)) {
        try {
            $tlsPool = "$($env:PIM_ACR_AGENT_POOL)".Trim()
            $tlsReg = ''; try { if ($loginServer) { $tlsReg = "$((Split-PimImageReference -Image "$loginServer/x:y").registryName)" } } catch { $tlsReg = '' }
            $tlsArm = { param($p) Invoke-PimArm -Method GET -Path $p }
            # CUSTOMER-TRUST-LAYER-1 point 8: the customer CA layer ON (the recorded fact) = the short no-decrypt list in the note
            $tlsCt = $false; try { $tlsCt = [bool](ConvertTo-PimCustomerTrustFact -Fact (Get-PimSqlSettingRaw -ConnectionString (Get-PimUpdaterStoreCsHealed) -Name (Get-PimCustomerTrustStateSettingName))).enabled } catch { $tlsCt = $false }
            $tlsNote = Get-PimTlsInspectionNote -Text $ErrorText -HasPool:([bool]$tlsPool) -CustomerTrust $tlsCt `
                           -ResolveSubnet { param($sn) Resolve-PimTlsSourceSubnetLabel -Arm $tlsArm -Subnet $sn -SubscriptionId "$sub" -ResourceGroup "$rg" -ManagerApp "$managerApp" -RegistryName $tlsReg -PoolName $tlsPool } `
                           -LineOfSight { param($sn) Invoke-PimTlsLineOfSight -Subnet $sn }
            if ($tlsNote) { Say $tlsNote 'Yellow'; $ErrorText = "$ErrorText -- $tlsNote" }
        } catch { }
    }
    # OPEN-13 / framework 8.8: the run's last stage event (done | failed | rollback | waiting) -- every exit path comes here.
    # Best effort: never throws, never changes the outcome below.
    if ($script:PimUpdTrack) {
        try {
            $utTo = "$ToVersion".Trim(); if (-not $utTo) { $utTo = "$($script:PimRingApproved)".Trim() }
            [void](Complete-PimUpdateTrack -Track $script:PimUpdTrack -Outcome $Outcome -ErrorText $ErrorText -FromVersion (Get-PimUpdTrackFromVersion) -ToVersion $utTo -RolledBack:([bool]$script:PimUpdTrackRolledBack) -Retry $Retry)
        } catch { }
        # BUILD-TRANSIENT-1: -Retry is the SAME object recorded in UpdateState below (the run report's Retry) -- it was built
        # before this function was called (Get-PimUpdaterBuildRetryStatement), so the stage-failed event and the report agree.
    }
    # The vendor telemetry keeps its closed vocabulary: ahead = a good run with nothing to do ('ok'); attention is still
    # something an operator has to act on, so Invardia sees it ('failed', with the actionable text).
    $telOutcome = switch ($Outcome) { 'ahead' { 'ok' } 'attention' { 'failed' } 'waiting' { 'skipped' } default { $Outcome } }
    if ($TelemetryOutcome) { $telOutcome = $TelemetryOutcome }
    try {
        if (-not (Get-Command New-PimUpdateTelemetryRecord -ErrorAction SilentlyContinue)) { return }
        # RING-AUTHORITY-1: the EFFECTIVE ring of this run (the ring /head named), else PIM_UPDATE_RING (framework 8.4 Ring); a
        # malformed / refused / busy ring check reports the LAST recorded ring (Get-PimUpdaterRunRing), never the own ring
        $telPrev = $null
        if (Test-PimUpdaterRingInDoubt) { try { $telCs = Get-PimSqlConnectionString; if ("$telCs".Trim()) { $telPrev = Read-PimUpdateState -ConnectionString $telCs } } catch { $telPrev = $null } }
        $rec = New-PimUpdateTelemetryRecord -Environment $rg -Ring "$((Get-PimUpdaterRunRing -Previous $telPrev).ring)" `
                    -FromVersion "$($env:PIM_UPDATE_LAST_BUILT)" -ToVersion $ToVersion `
                    -Action $Action -Outcome $telOutcome -ErrorText $ErrorText `
                    -DurationSeconds ([int]([datetime]::UtcNow - $script:PimUpdateStartedUtc).TotalSeconds)
        [void](Send-PimUpdateTelemetry -Record $rec -Log { param($m) Say $m 'DarkGray' })
    } catch { }                                      # telemetry can never break the update

    # ---- §71.43 THE SAME FACTS, RECORDED IN THIS ENVIRONMENT'S OWN STORE ------------------------
    # 🔑 The blob above is WRITE-ONLY from here (PIM-UpdateTelemetry.ps1, header): the environment
    # cannot read back what it reported, so the Manager could never answer "which ring am I on?".
    # This writes the same run to pim.Settings['UpdateState'], where the Manager already reads
    # everything else -- and it is the ONLY place the ring exists inside the environment, because
    # PIM_UPDATE_RING lives on THIS job and not on ca-pim-manager.
    # 🔴 SAME FAIL-SAFE DIRECTION. Save-PimUpdateState never throws; a settings write that did not
    # land is a note in the log and nothing more. An update that succeeded is never reported as
    # failed, or refused, because a reporting write failed.
    try {
        if (-not (Get-Command New-PimUpdateStateRecord -ErrorAction SilentlyContinue)) { return }
        $csState = $null
        try { $csState = Get-PimSqlConnectionString } catch { $csState = $null }
        if (-not "$csState".Trim()) {
            # 🪤 UPD-15 AGAIN, ONE PHASE EARLIER. The store self-heal (Resolve-PimUpdaterStoreSettings)
            # runs at the SCHEMA phase, so an updater that carries no PIM_SqlServer -- the test-tenant
            # shape -- would record nothing on any run that refuses BEFORE it, which is precisely the
            # run whose ring an operator wants to see. $app is the Manager this run already read; it
            # is $null on the earliest exits and that simply yields no store, as before.
            try {
                $heal = Resolve-PimUpdaterStoreSettings -JobServer "$($global:PIM_SqlServer)" -JobDatabase "$($global:PIM_SqlDatabase)" `
                            -ManagerStore (Get-PimAcaStoreSettings -Resource $app) -ManagerApp $managerApp
                if ($heal.source -eq 'manager' -and "$($heal.server)".Trim()) {
                    Set-Variable -Name 'PIM_SqlServer' -Scope Global -Value "$($heal.server)"
                    if ("$($heal.database)".Trim()) { Set-Variable -Name 'PIM_SqlDatabase' -Scope Global -Value "$($heal.database)" }
                    try { $csState = Get-PimSqlConnectionString } catch { $csState = $null }
                }
            } catch { }
        }
        if (-not "$csState".Trim()) {
            Say 'update state: no store to record it in (the ring will show as "not recorded" in the Manager).' 'DarkGray'
            return
        }
        # DATA-PIM-011: a failed settings copy whose warning could not be registered earlier in this run (the database was away)
        if ("$($script:PimSettingsCopyWhy)" -and (Get-Command Register-PimUpdateJobCopyReport -ErrorAction SilentlyContinue)) {
            if ((Register-PimUpdateJobCopyReport -ConnectionString "$csState").done) { $script:PimSettingsCopyWhy = '' }
        }
        # ACCESS-COPY-WARN-REPORT-1: the same for the copy of who may use PIM Manager
        if ("$($script:PimAccessCopyWhy)" -and (Get-Command Register-PimAccessCopyReport -ErrorAction SilentlyContinue)) {
            if ((Register-PimAccessCopyReport -ConnectionString "$csState" -Overdue ([bool]$script:PimAccessCopyOverdue)).done) { $script:PimAccessCopyWhy = '' }
        }
        # ACCESS-ROLL-STUCK-1: the same for the refusal of direct writes to the access table
        if ("$($script:PimAccessRefusalAnswer)" -and (Get-Command Register-PimAccessRefusalReport -ErrorAction SilentlyContinue)) {
            if ((Register-PimAccessRefusalReport -ConnectionString "$csState" -Answer "$($script:PimAccessRefusalAnswer)" -RunId "$($script:PimAccessRefusalRun)").done) { $script:PimAccessRefusalAnswer = '' }
        }
        $prev = Read-PimUpdateState -ConnectionString $csState
        # RING-AUTHORITY-1 point 4(d): Ring = the EFFECTIVE ring this run updated from; updateRingSource 'record' | 'own' -> the
        # heartbeat's Update.ringSource (New-PimUplinkUpdateField). A run that never asked (Community, an early exit) records ''.
        # A malformed / refused / busy ring check updated from nothing: the LAST record's ring + source are carried on
        # (Get-PimUpdaterRunRing; as EPS keeps its last stored values) -- never the own ring reported as the effective one.
        $runRing = Get-PimUpdaterRunRing -Previous $prev
        # UPDATE-HOLD-REPORT-1: the code update days in plain words, for the heartbeat's Update.days; unreadable = '' = not recorded
        $updDays = ''; try { $updDays = "$(Get-PimUpdateNowDaysText -Days "$($env:PIM_UPDATE_NIGHTLY_DAYS)")" } catch { $updDays = '' }
        $stateRec = New-PimUpdateStateRecord -Environment $rg -Ring "$($runRing.ring)" -UpdateDays $updDays `
                        -UpdateRingSource "$($runRing.source)" `
                        -Hold ("$($env:PIM_UPDATE_HOLD)".Trim() -eq '1') `
                        -ApprovedVersion $script:PimRingApproved -ApprovedReason $script:PimRingApprovedReason `
                        -RunningVersion $script:PimRunningVersion `
                        -LastBuiltVersion "$($env:PIM_UPDATE_LAST_BUILT)" -TargetVersion $ToVersion `
                        -Action $Action -Outcome $Outcome -ErrorText $ErrorText -Previous $prev `
                        -Source "$($env:PIM_UPDATE_SOURCE)" -WaitingSinceUtc $WaitingSinceUtc -SqlAccess $script:PimSqlAccessVerdict -SignIn $script:PimSignInLayer -EnginePermissions $script:PimEnginePermissionCheck -SetupFacts $script:PimSetupFacts `
                        -BuildPool $script:PimBuildPoolState -NoBuildPool:([bool]$script:PimBuildPoolNone) -Retry $Retry `
                        -RollRetry $(if ($PartialRoll -and -not $script:PimWayBack -and (Get-Command New-PimUpdateRollRetryInfo -ErrorAction SilentlyContinue)) { New-PimUpdateRollRetryInfo -Previous $prev -TargetVersion "$ToVersion" } else { $null }) -WaitReason $WaitReason -UpdatesOff "$(if ($script:PimUpdatesSwitch) { $script:PimUpdatesSwitch.reason })" `
                        -DurationSeconds ([int]([datetime]::UtcNow - $script:PimUpdateStartedUtc).TotalSeconds)
        $saved = Save-PimUpdateState -ConnectionString $csState -Record $stateRec
        if ($saved.ok) { Say "update state: recorded ring '$($stateRec.ring)' / $Outcome in pim.Settings" 'DarkGray' }
        else { Say "update state: NOT recorded (the update itself is unaffected): $($saved.reason)" 'DarkGray' }
        # 2026-10-07 (operator: "maybe it is a good idea to rerun that after each update"): after a successful roll, refresh
        # the tenant cache and then the drift check at the engine's next tick (within 5 minutes) instead of up to 12 h / 4 h
        # later -- a new version reads with new code, so its pages should not show what the old one cached. Queued in
        # order (the tick drains triggers in list order); a trigger already queued for a type is not queued twice.
        # DRIFT-RERUN-1 (2026-12-01): an IMAGE-ONLY roll (same code, new base image; Get-PimImageOnlyUpdateDecision) queues
        # nothing -- the pages would read with the same code. Internal ran drift-snapshot (18-34 min) 21x in 5 days, every
        # one right after a roll, incl. the nightly image rolls. Unknown (decision not made on this path) = queue, as before.
        $__imgOnlyRoll = [bool]($script:PimImageOnly -and $script:PimImageOnly.imageOnly)
        if ($Action -eq 'rolled' -and $Outcome -eq 'ok' -and $__imgOnlyRoll) { Say "after the update: image-only roll -- no cache / drift refresh queued (same code)" 'DarkGray' }
        if ($Action -eq 'rolled' -and $Outcome -eq 'ok' -and -not $__imgOnlyRoll -and (Get-Command Get-PimSqlSetting -ErrorAction SilentlyContinue)) {
            try {
                $list = @(@(Get-PimSqlSetting -ConnectionString $csState -Name 'SchedulerTriggers') | Where-Object { $null -ne $_ })
                $added = @()
                foreach ($jt in 'tenant-cache', 'drift-snapshot') {
                    if (@($list | Where-Object { "$($_.type)" -eq $jt }).Count) { continue }
                    $list += [pscustomobject][ordered]@{ type = $jt; scope = 'All'; reason = "run-now:$jt (after the update to $ToVersion)"; requestedUtc = [datetime]::UtcNow.ToString('o'); job = $jt }
                    $added += $jt
                }
                if ($added.Count) {
                    # IMP-39: -ValueJson -- a one-element list through -Value is stored as a bare object, not an array.
                    Set-PimSqlSetting -ConnectionString $csState -Name 'SchedulerTriggers' -ValueJson (ConvertTo-Json -InputObject @($list) -Depth 6 -Compress)
                    Say "after the update: queued $($added -join ' + ') for the engine's next run" 'DarkGray'
                }
            } catch { Say "after the update: the cache refresh could not be queued ($($_.Exception.Message)) -- it runs on its own schedule" 'DarkGray' }
        }
    } catch { }                                      # recording can never break the update
    } finally { Stop-PimUpdaterOpenRun }   # UPDATE-GOES-ON-1: after the outcome, also when that could not be recorded and after an error. A run stopped between the two, or a note that stays: the outcome says that it ended
}

# Defined right AFTER Send-PimUpdateOutcome (which calls them at run time), so a test that lifts the function from its header
# to the next marker carries them too.
function Test-PimUpdaterRingInDoubt {
    <# RING-AUTHORITY-1 4(c)/(d): this run's RING CHECK (the one /head) was malformed, refused or busy (503 / 429) -- it named no
       ring this run updated from. A later busy call (the manifest pull) does not count: the ring check itself was answered. #>
    return [bool]($script:PimRingAuth -and ($script:PimRingAuth.malformed -or $script:PimRingAuth.refused -or $script:PimRingAuth.busy))
}
function Get-PimUpdaterRunRing {
    <#
      RING-AUTHORITY-1 4(d) (review of 3.1.82, lupd round 3; EPS keeps its last stored values): the ring + ring source a run
      reports (UpdateState ring / updateRingSource, the telemetry Ring). Normally the ring this run's /head named (else
      PIM_UPDATE_RING) and $script:PimRingSource. A run whose ring check was MALFORMED, REFUSED or BUSY updated from nothing:
      it carries the previous record's ring and updateRingSource on (-Previous), so the heartbeat keeps saying the ring the
      install last updated from -- never the own ring as if it were the effective one. No previous ring = as before.
      @{ ring; source; carried }. Never throws.
    #>
    param([AllowNull()][object]$Previous)
    try {
        if ((Test-PimUpdaterRingInDoubt) -and $null -ne $Previous -and -not ($Previous -is [string])) {
            $pRing = "$(Get-PimUpdateStateField -Object $Previous -Key 'ring')".Trim()
            $pSrc = "$(Get-PimUpdateStateField -Object $Previous -Key 'updateRingSource')".Trim()
            if ($pRing -match '^[0-3]$') { return @{ ring = $pRing; source = $pSrc; carried = $true } }
        }
    } catch { }
    return @{ ring = $(if ($script:PimRingAuth -and "$($script:PimRingAuth.ring)") { "$($script:PimRingAuth.ring)" } else { "$($env:PIM_UPDATE_RING)" })
              source = "$($script:PimRingSource)"; carried = $false }
}

# ---- SEC-LANE-1 (owner 2026-11-14) -- WHAT THIS INSTALL RUNS, REPORTED BY THE INSTALL ITSELF ----------------------------------
# After the outcome is recorded (so it lands in THIS run's record, read-modify-write; New-PimUpdateStateRecord carries it on):
# every app / job container -> component, repo, digest, .NET (PIM-RunningImages.ps1), read from the install's own registry
# with this job's identity -- a private registry nobody outside can read is reported too. -MaxAgeMinutes: a run that changed
# nothing re-reads only when the recorded read is older than that. Best effort: never changes the outcome or the exit code.
function Save-PimUpdaterRunningImages {
    param([int]$MaxAgeMinutes = 0, [switch]$Quiet)   # -Quiet: recorded, its line not said (the 15-minute check stays ONE line)
    try {
        $riCs = $null; try { $riCs = Get-PimSqlConnectionString } catch { $riCs = $null }
        if (-not "$riCs".Trim()) { return }
        $riUs = Read-PimUpdateState -ConnectionString $riCs
        if (-not $riUs -or $riUs -is [string]) { return }
        if ($MaxAgeMinutes -gt 0) {
            $riOld = @(Get-PimUpdateStateField -Object $riUs -Key 'runningImages' | Where-Object { $_ })
            $riLast = $null
            foreach ($x in $riOld) { $t = [datetime]::MinValue; if ([datetime]::TryParse("$($x.readUtc)", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$t)) { if (-not $riLast -or $t -gt $riLast) { $riLast = $t } } }
            if ($riLast -and ([datetime]::UtcNow - $riLast).TotalMinutes -lt $MaxAgeMinutes) { return }
        }
        $riRes = @(Get-PimRegistryPruneResources -SubscriptionId $sub -ResourceGroup $rg -ApiVersion $script:PimAcaApi | Where-Object { "$($_.name)" -notmatch ' revision ' })
        $riList = @(Get-PimRunningImages -Resources $riRes -Resolve { param($i) Resolve-PimRegistryImage -Image $i })
        # the shared job's own state is recorded also when no image could be listed (the images stored before stay)
        if (-not $riList.Count -and -not $script:PimIuAdopt) { return }
        # SHARED-IMAGE-JOB-ADOPT-1: the shared image-update job's own fields (its phase, result, set, error), and the Microsoft image
        # each entry sits on -- only for exactly the image it runs, a known one kept (Merge-PimIuImageBase). Not readable = the fields
        # stored before stay, and the next read is in an hour, like any other (the record below is written all the same).
        $riHb = $null
        if ($script:PimIuAdopt) { $riHb = Get-PimIuHeartbeat -Job $script:PimIuJob -Key "$($script:PimIuKey)" }
        $riUs = Read-PimUpdateState -ConnectionString $riCs   # again: the reads above may have taken minutes -- only this step's own fields change
        if (-not $riUs -or $riUs -is [string]) { Say 'running images: not recorded (the update state could not be read again)' 'Yellow'; return }
        $riH = [ordered]@{}; foreach ($pp in $riUs.PSObject.Properties) { $riH[$pp.Name] = $pp.Value }
        if ($script:PimIuAdopt) {
            if ($riList.Count) { $riList = @(Merge-PimIuImageBase -Items $riList -Ours @($(if ($riHb) { $riHb.runningImages }) | Where-Object { $_ }) -Previous @(Get-PimUpdateStateField -Object $riUs -Key 'runningImages' | Where-Object { $_ })) }
            $riPrev = Get-PimUpdateStateField -Object $riUs -Key 'imageUpdate'
            $riFld = $riHb
            # IU-WARNING-KEPT-1: an execution whose shared image step did not decide (it ended early: another execution does it) writes
            # what the last deciding run found -- never an empty note that erases the warning, never the job's fields blanked
            $riDec = [bool]$script:PimIuDecided
            $riNote = $(if ($riDec) { "$($script:PimIuNote)" } else { Get-PimIuStateNote -Record $riPrev })
            $riRef = $(if ($riDec) { "$($script:PimIuRefused)" } else { "$(Get-PimUpdateStateField -Object $riPrev -Key 'refused')" })
            $riWts = @($(if ($riDec) { @($script:PimIuWaits) } else { @("$(Get-PimUpdateStateField -Object $riPrev -Key 'waits')" -split ',\s*' | Where-Object { $_ }) }))
            if (-not $riHb -and ($script:PimIuJob -or -not $riDec) -and $riPrev) { $riFld = [ordered]@{}; foreach ($k in 'imageUpdatePhase', 'imageUpdateResult', 'imageUpdateSequence', 'imageUpdateError', 'imageUpdateTool') { $riFld[$k] = (Get-PimUpdateStateField -Object $riPrev -Key $k) } }
            $riRec = ConvertTo-PimIuStateRecord -Heartbeat $riFld -StateKey $(if ($riDec) { Get-PimIuStateKey -Job $script:PimIuJob -Note $riNote -Unread ("$($script:PimIuState)" -eq 'error') } else { "$(Get-PimUpdateStateField -Object $riPrev -Key 'key')" }) -Note $riNote -Waits $riWts -PhaseKey $(if ($riDec) { Get-PimIuPhaseKey -Job $script:PimIuJob } else { "$(Get-PimUpdateStateField -Object $riPrev -Key 'phaseKey')" }) -Refused $riRef -Corrected @($script:PimIuCorrected) -Previous $riPrev -LastRun $(if ($riDec) { $script:PimIuLastRun } else { Get-PimUpdateStateField -Object $riPrev -Key 'lastRun' })
            if ("$($script:PimIuBaseWhy)") {
                $riRec['baseWhy'] = "$($script:PimIuBaseWhy)"
                if ("$(Get-PimUpdateStateField -Object $riPrev -Key 'baseWhy')" -cne "$($script:PimIuBaseWhy)") { Say "shared image update: the Microsoft image of a resource is not told -- $($script:PimIuBaseWhy); a known one is kept, read again within the hour" 'Yellow' }
            }
            $riH['imageUpdate'] = $riRec
        }
        if ($riList.Count) { $riH['runningImages'] = @($riList) }
        $riSv = Save-PimUpdateState -ConnectionString $riCs -Record ([pscustomobject]$riH)
        if (-not $riSv.ok) { Say "running images: not recorded ($($riSv.reason))" 'Yellow'; return }
        if (-not $Quiet) { Say "running images: $(@($riList | ForEach-Object { "$($_.component)=$("$($_.digest)".Replace('sha256:', '').Substring(0, [Math]::Min(12, "$($_.digest)".Replace('sha256:', '').Length)))$(if ($_.dotnet) { " .NET $($_.dotnet)" })" }) -join '; ')" 'DarkGray' }
    } catch { Say "running images: not recorded ($((("$($_.Exception.Message)") -split "`n")[0]))" 'DarkGray' }
}

# ---- SEC-PATCH-PIPELINE-1 point 6 (owner 2026-11-26 via Invardia) -- NOTHING OLD ANSWERS, the LAST step of every swap ---------
# On the normal path AND the image-only path (both end here, after the roll + the clean-up), and on the quiet exits at most
# every 6 h: every Container App of the install is read (activeRevisionsMode, the active revisions, the traffic); one that is
# not Single with ONE active revision at 100 % latest is set back -- Single + latest 100 % through the read-modify-write of
# properties.configuration (Set-PimArmAcaAppConfiguration, PIM-ArmSetup.ps1), read back, any other active revision
# deactivated (engine/_shared/PIM-RevisionMode.ps1 has the rules; an app whose latest revision is not ready is NOT changed).
# The fact goes into THIS run's record (UpdateState.revisions, read-modify-write; carried on by later records) and the
# heartbeat sends it as Update.revisions. Best effort: never changes the outcome or the exit code. PIM_UPDATE_NO_REVISION_FIX=1
# = read and report only.
function Save-PimUpdaterRevisions {
    param([int]$MaxAgeMinutes = 0)
    try {
        $rvCs = $null; try { $rvCs = Get-PimSqlConnectionString } catch { $rvCs = $null }
        if (-not "$rvCs".Trim()) { return }
        $rvUs = Read-PimUpdateState -ConnectionString $rvCs
        if (-not $rvUs -or $rvUs -is [string]) { return }
        if ($MaxAgeMinutes -gt 0) {
            $rvOld = Get-PimUpdateStateField -Object $rvUs -Key 'revisions'
            $rvT = [datetime]::MinValue
            if ($rvOld -and [datetime]::TryParse("$($rvOld.readUtc)", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$rvT) -and ([datetime]::UtcNow - $rvT).TotalMinutes -lt $MaxAgeMinutes) { return }
        }
        $rvApps = @(Invoke-PimArm -Method GET -Path "/subscriptions/$sub/resourceGroups/$rg/providers/Microsoft.App/containerApps" -ApiVersion $script:PimAcaApi -All | Where-Object { $_ })
        if (-not $rvApps.Count) { return }
        $rvArmLib = Join-Path $solRoot 'engine\_shared\PIM-ArmSetup.ps1'
        $rvFix = $null
        if ("$($env:PIM_UPDATE_NO_REVISION_FIX)".Trim() -ne '1') {
            $rvFix = { param($App)
                if (-not (Get-Command Set-PimArmAcaAppConfiguration -ErrorAction SilentlyContinue)) { . $rvArmLib }
                # 3.1.71 review K1: the same write removes a stale rollback pin marker (only sent when the app carries one)
                [void](Set-PimArmAcaAppConfiguration -SubscriptionId $sub -ResourceGroup $rg -Name "$($App.name)" -Mutate { param($c) Set-PimRevisionModeSingleConfig -Configuration $c } -MutateTags { param($t) Remove-PimRollbackPinTag -Tags $t }) }
        }
        # 3.1.70 review F1: ONLY PIM's own apps -- the Manager and an app on the Manager's repository (the roll's rule)
        $rvMgr = @($rvApps | Where-Object { "$($_.name)" -ieq $managerApp })[0]
        $rvMgrImg = ''; if ($rvMgr) { $rvMc = Get-PimAcaManagerContainer -App $rvMgr -ContainerName $(if ("$container".Trim()) { $container } else { $managerApp }); if ($rvMc) { $rvMgrImg = "$($rvMc.image)" } }
        $rvRes = Invoke-PimRevisionModeCheck -Apps $rvApps -ManagerApp $managerApp -ManagerImage $rvMgrImg `
                    -ListRevisions { param($App) @(Invoke-PimArm -Method GET -Path "$($App.id)/revisions" -ApiVersion $script:PimAcaApi -All) } `
                    -Fix $rvFix `
                    -ReadApp { param($App) Invoke-PimArm -Method GET -Path "$($App.id)" -ApiVersion $script:PimAcaApi } `
                    -Deactivate $(if ($rvFix) { { param($App, $Name) [void](Invoke-PimArm -Method POST -Path "$($App.id)/revisions/$Name/deactivate" -ApiVersion $script:PimAcaApi -Body @{}) } } else { $null }) `
                    -Log { param($l) Say "  $l" $(if ("$l" -match 'could not|reads back|not changed|not single') { 'Yellow' } else { 'Cyan' }) }
        if ($null -eq $rvRes.fact) { return }
        $rvUs = Read-PimUpdateState -ConnectionString $rvCs   # again: the fix may have taken minutes
        if (-not $rvUs -or $rvUs -is [string]) { return }
        $rvH = [ordered]@{}; foreach ($pp in $rvUs.PSObject.Properties) { $rvH[$pp.Name] = $pp.Value }
        $rvH['revisions'] = $rvRes.fact
        [void](Save-PimUpdateState -ConnectionString $rvCs -Record ([pscustomobject]$rvH))
        Say ("revisions: {0} PIM app(s), single={1}, highest active={2}{3}{4}" -f $rvRes.fact.apps, $rvRes.fact.single, $rvRes.fact.activeRevisions, $(if ($rvRes.fixed) { ", $($rvRes.fixed) set back to Single" } else { '' }), $(if ($rvRes.foreign) { "; $($rvRes.foreign) other app(s) not PIM's, left alone" } else { '' })) $(if ($rvRes.fact.single) { 'DarkGray' } else { 'Yellow' })
    } catch { Say "revisions: not checked ($((("$($_.Exception.Message)") -split "`n")[0]))" 'DarkGray' }
}

# ---- RING-AUTHORITY-1 4(c) (Invardia 2026-12-04: "per-run converges that do not depend on the ring still run") ----------------
# Review of 3.1.82, lupd round 3: the malformed / refused / busy exits of the ring check skipped the per-run steps the quiet
# exit runs. These three need no ring and make no Invardia call (ARM + the install's own registry + the store), so they run on
# every one of those exits, in the quiet exit's order: the leftover caj-pim-secupdate removal BEFORE the outcome record, the
# running images and the revisions AFTER it (they write into the run record). Best effort: never changes the exit.
function Invoke-PimUpdaterRingFreeSteps {
    param([Parameter(Mandatory)][ValidateSet('before-outcome', 'after-outcome')][string]$Phase)
    if ($Phase -eq 'before-outcome') {
        if (Get-Command Invoke-PimUpdaterSecUpdateRemoval -ErrorAction SilentlyContinue) { [void](Invoke-PimUpdaterSecUpdateRemoval) }
        return
    }
    Save-PimUpdaterRunningImages -MaxAgeMinutes 360   # SEC-LANE-1
    Save-PimUpdaterRevisions -MaxAgeMinutes 360       # SEC-PATCH-PIPELINE-1 pt 6
    # DATA-PIM-001b (review C3): the settings' SuperAdmins / Admins / Delegated admins are bound on a run that rolls nothing too
    # (a no-op once bound; never throws), so nobody named there waits for a later roll to get their role
    if (Get-Command Invoke-PimUpdaterEsbStep -ErrorAction SilentlyContinue) { Invoke-PimUpdaterEsbStep -When 'no roll' }
    # DATA-PIM-001: the release that brings the access table is ROLLED by the previous updater; this (new) updater's
    # follow-up run lands here (nothing to roll) and copies Manager access into pim.AccessGrant -- and every later run
    # re-syncs the copy's own rows (once in step: lowers and ends only)
    if (Get-Command Invoke-PimUpdaterAccessGrantStep -ErrorAction SilentlyContinue) { [void](Invoke-PimUpdaterAccessGrantStep -When 'no roll') }
}

# ---- SCHEMA-QUIESCE-818 (framework 8.18; owner 2026-11-05 "it can destroy schema") -- NO DATABASE CHANGE UNDER A RUN -------
# An update never cancels a running run and never changes the database schema under one: before ANY DDL this run makes it
# reads the executions of the install's PIM jobs (the same ARM read as its own, engine/_shared/PIM-SchemaQuiesce.ps1), holds
# the scheduled jobs (pim.Settings UpdateSchemaHold, read by the tick and the pull at their start), waits while one runs
# (bounded) and DEFERS -- outcome 'waiting', no schema step, no roll -- when one is still running at the bound. Unreadable
# executions count as running. Nothing is ever stopped. The hold is lifted when this run records its outcome.
$script:PimSchemaHoldCs   = ''      # the store this run's hold was written to ('' = no hold set by this run)
$script:PimSchemaQuiet    = $false  # this run waited until no PIM job ran AND holds the scheduled jobs
$script:PimSchemaDeferred = $null   # the quiesce result when the schema step was deferred
function Clear-PimUpdaterSchemaHold {
    if (-not "$($script:PimSchemaHoldCs)".Trim()) { return }
    $sqClearCs = "$($script:PimSchemaHoldCs)"; $script:PimSchemaHoldCs = ''; $script:PimSchemaQuiet = $false
    try {
        Set-PimSqlSetting -ConnectionString $sqClearCs -Name (Get-PimSchemaHoldSettingName) -ValueJson (ConvertTo-Json -InputObject (New-PimSchemaHoldClearRecord -By $selfJob) -Compress)
        Say 'schema quiesce: the hold on the scheduled jobs is lifted' 'DarkGray'
    } catch { Say "schema quiesce: the hold could not be lifted ($((("$($_.Exception.Message)") -split "`n")[0])) -- it expires by itself" 'Yellow' }
}
# SCHEMA-QUIESCE-LONG-SNAPSHOT (3): the last log line of a run already past 3x its usual length, from the job's environment
# workspace. READ ONLY (two ARM GETs + one Log Analytics query -- a POST that only reads). Best effort: no right / no workspace /
# no row = $null = the run is NOT called hung. Never stops anything.
$script:PimSqLogCid = ''
function Get-PimUpdaterRunLastLogUtc {
    param([string]$Job, [string]$Execution)
    try {
        if (-not $script:PimSqLogCid) {
            $sqJ = Invoke-PimArm -Method GET -Path "/subscriptions/$sub/resourceGroups/$rg/providers/Microsoft.App/jobs/$Job" -ApiVersion $script:PimAcaApi
            $sqE = Invoke-PimArm -Method GET -Path "$($sqJ.properties.environmentId)" -ApiVersion $script:PimAcaApi
            $script:PimSqLogCid = "$($sqE.properties.appLogsConfiguration.logAnalyticsConfiguration.customerId)".Trim()
        }
        if (-not $script:PimSqLogCid) { return $null }
        $sqQ = "ContainerAppConsoleLogs_CL | where ContainerGroupName_s startswith '$("$Execution".Replace("'", "''"))' | summarize last = max(TimeGenerated)"
        $sqR = Invoke-PimRest -Method POST -Url "https://api.loganalytics.io/v1/workspaces/$($script:PimSqLogCid)/query" -Resource 'https://api.loganalytics.io' -Body @{ query = $sqQ; timespan = 'P1D' }
        $v = @(@(@($sqR.tables)[0].rows)[0])[0]
        if ("$v".Trim()) { return (ConvertTo-PimSchemaQuiesceUtc $v) } else { return $null }
    } catch { return $null }
}
# ROLL-HUNG-1 (framework, Invardia 2026-11-20): the COUNT of a candidate run's log lines since its start, from the same
# workspace. READ ONLY (the same two ARM GETs + one Log Analytics query). THROWS when the log cannot be read, so "could not
# read" is never taken for "zero lines": no workspace, a query error, no row, a non-number -- and also when the workspace
# holds NO line of this job's other runs in the last 2 days (then the query cannot prove silence: a wrong table or column
# would otherwise read as zero lines and stop a live run).
# 3.1.92 release review D: the query window is the RUN's own life (its start - 5 min .. now), never a fixed 2 days -- a run that
# started before a fixed window and logged early would read as zero lines and be stopped. A run older than 7 days cannot be read
# whole: UNREADABLE (a throw: never "hung").
function Get-PimUpdaterRunLogWindow {
    <# PURE. -> @{ ok; fromUtc (the run's own lines from here); proofFromUtc (the job's other runs, the silence proof: the earlier of
       fromUtc and now - 2 days, as before); timespan (ISO 8601 hours covering proofFromUtc .. now, + 1 h); reason }. #>
    param([AllowNull()][object]$StartUtc, [datetime]$NowUtc = ([datetime]::UtcNow), [int]$MaxDays = 7)
    if ($StartUtc -isnot [datetime]) { return @{ ok = $false; fromUtc = $null; proofFromUtc = $null; timespan = ''; reason = 'the run has no start time' } }
    $from = ([datetime]::SpecifyKind($StartUtc, [DateTimeKind]::Utc)).AddMinutes(-5)
    $now = [datetime]::SpecifyKind($NowUtc.ToUniversalTime(), [DateTimeKind]::Utc)
    $span = $now - $from
    if ($span.TotalDays -gt $MaxDays) { return @{ ok = $false; fromUtc = $from; proofFromUtc = $null; timespan = ''; reason = "the run started more than $MaxDays days ago -- its log cannot be read whole, so it is never taken for hung" } }
    $proof = if ($from -lt $now.AddDays(-2)) { $from } else { $now.AddDays(-2) }
    $h = [int][Math]::Max(1, [Math]::Ceiling([Math]::Max(0, ($now - $proof).TotalHours)) + 1)
    return @{ ok = $true; fromUtc = $from; proofFromUtc = $proof; timespan = "PT$($h)H"; reason = '' }
}
function Get-PimUpdaterRunLogLines {
    param([string]$Job, [string]$Execution, [AllowNull()][object]$StartUtc)
    if (-not $script:PimSqLogCid) {
        $llJ = Invoke-PimArm -Method GET -Path "/subscriptions/$sub/resourceGroups/$rg/providers/Microsoft.App/jobs/$Job" -ApiVersion $script:PimAcaApi
        $llE = Invoke-PimArm -Method GET -Path "$($llJ.properties.environmentId)" -ApiVersion $script:PimAcaApi
        $script:PimSqLogCid = "$($llE.properties.appLogsConfiguration.logAnalyticsConfiguration.customerId)".Trim()
    }
    if (-not $script:PimSqLogCid) { throw "the job environment sends its logs to no Log Analytics workspace" }
    $llStart = ConvertTo-PimSchemaQuiesceUtc $StartUtc
    if ($null -eq $llStart) { throw "the run has no start time" }
    $llW = Get-PimUpdaterRunLogWindow -StartUtc $llStart
    if (-not $llW.ok) { throw "$($llW.reason)" }
    $llX = "$Execution".Replace("'", "''"); $llJn = "$Job".Replace("'", "''")
    $llQ = "ContainerAppConsoleLogs_CL | where TimeGenerated >= datetime($($llW.proofFromUtc.ToString("yyyy-MM-ddTHH:mm:ssZ"))) | summarize lines = countif(ContainerGroupName_s startswith '$llX' and TimeGenerated >= datetime($($llW.fromUtc.ToString("yyyy-MM-ddTHH:mm:ssZ")))), jobLines = countif(ContainerGroupName_s startswith '$llJn-')"
    $llR = Invoke-PimRest -Method POST -Url "https://api.loganalytics.io/v1/workspaces/$($script:PimSqLogCid)/query" -Resource 'https://api.loganalytics.io' -Body @{ query = $llQ; timespan = "$($llW.timespan)" }
    $llRow = @(@(@($llR.tables)[0].rows)[0])
    if ($llRow.Count -lt 2) { throw "the log query returned no row" }
    $llN = [long]-1; $llJl = [long]-1
    if (-not [long]::TryParse("$($llRow[0])", [ref]$llN) -or -not [long]::TryParse("$($llRow[1])", [ref]$llJl)) { throw "the log query returned no count" }
    if ($llN -eq 0 -and $llJl -eq 0) { throw "the workspace holds no log line of $Job since this run started, so silence cannot be proven" }
    return @{ lines = $llN }
}
# ROLL-HUNG-1: stop ONE hung execution and read its state back. The ONLY ARM write of the quiesce: POST .../executions/<x>/stop
# (Contributor on the install resource group, which the updater holds -- Microsoft.App/jobs/stop/action), then up to 12 reads
# 10 s apart until it is no longer Running. Returns the status read back ('Stopped' = stopped); throws when the call fails.
function Stop-PimUpdaterHungExecution {
    param([string]$Job, [string]$Execution)
    $shBase = "/subscriptions/$sub/resourceGroups/$rg/providers/Microsoft.App/jobs/$Job"
    # FIXED 3.1.74 (support fix request af4a93aa, SUP-2026-00698 / 00729): WITH an empty JSON body. Invoke-PimRest sets the
    # Content-Type only when a body is given, and ARM answers a body-less POST .../stop with HTTP 415 (no error body) -- read on
    # a ring-2 install 2026-11-28: every 15-min retry failed that way until the hung run hit its 24 h replica timeout. The Manager's
    # cancel (Open-PimManager) and Stop-PimAcaJobExecutions already send -Body @{}.
    $null = Invoke-PimArm -Method POST -Path "$shBase/executions/$Execution/stop" -ApiVersion '2025-01-01' -Body @{}
    $shSt = ''
    for ($shI = 0; $shI -lt 12; $shI++) {
        Start-Sleep -Seconds 10
        try {
            $shList = Invoke-PimArm -Method GET -Path "$shBase/executions" -ApiVersion $script:PimAcaApi
            $shSt = "$(@(@($shList.value) | Where-Object { $_ -and "$($_.name)" -eq $Execution })[0].properties.status)".Trim()
        } catch { $shSt = '' }
        if ($shSt -and $shSt -ine 'Running') { break }
    }
    return $shSt
}
# STUCK-RUN-TELEMETRY-1 (3) (owner 2026-11-28, 3.1.74): the start evidence of ONE execution from the job environment's Log
# Analytics workspace (the same workspace and right as Get-PimUpdaterRunLogLines; READ ONLY). Counts its replica's system-log
# lines: the scheduling line (AssigningReplica), the start lines (container created / started / ended; a pulled image alone is not a start) and its
# console lines. THROWS when the log cannot be read, so "could not read" is never taken for "never started".
function Get-PimUpdaterReplicaStartCounts {
    param([string]$Job, [string]$Execution)
    if (-not $script:PimSqLogCid) {
        $rsJ = Invoke-PimArm -Method GET -Path "/subscriptions/$sub/resourceGroups/$rg/providers/Microsoft.App/jobs/$Job" -ApiVersion $script:PimAcaApi
        $rsE = Invoke-PimArm -Method GET -Path "$($rsJ.properties.environmentId)" -ApiVersion $script:PimAcaApi
        $script:PimSqLogCid = "$($rsE.properties.appLogsConfiguration.logAnalyticsConfiguration.customerId)".Trim()
    }
    if (-not $script:PimSqLogCid) { throw "the job environment sends its logs to no Log Analytics workspace" }
    $rsX = "$Execution".Replace("'", "''")
    $rsQ = "let x = '$rsX'; let sys = ContainerAppSystemLogs_CL | where TimeGenerated > ago(2d) and ReplicaName_s startswith strcat(x, '-'); " +
           "print scheduled = toscalar(sys | where Reason_s =~ 'AssigningReplica' | count), " +
           # 3.1.74 round 1 (reviewer 1; SUP-2026-00781: PulledImage, then no ContainerCreated for 3.5 h): a pulled image is NOT a
           # start -- only a created / started / ended container is (a healthy run logs ContainerCreated ~25 s after scheduling)
           "started = toscalar(sys | where Reason_s in~ ('ContainerCreated', 'ContainerStarted', 'ContainerTerminated', 'ProcessExited') | count), " +
           "console = toscalar(ContainerAppConsoleLogs_CL | where TimeGenerated > ago(2d) and ContainerGroupName_s startswith x | count)"
    $rsR = Invoke-PimRest -Method POST -Url "https://api.loganalytics.io/v1/workspaces/$($script:PimSqLogCid)/query" -Resource 'https://api.loganalytics.io' -Body @{ query = $rsQ; timespan = 'P2D' }
    $rsRow = @(@(@($rsR.tables)[0].rows)[0])
    if ($rsRow.Count -lt 3) { throw "the log query returned no row" }
    return @{ scheduled = $rsRow[0]; started = $rsRow[1]; console = $rsRow[2] }
}
# STUCK-RUN-TELEMETRY-1 (3): EVERY updater execution (the 15-minute quick check and the waiting quiesce of a full run) stops a
# run of any PIM job the platform never started (engine/_shared/PIM-SchemaQuiesce.ps1 Invoke-PimNeverStartedScan): one ARM read
# per job, the log only for a run Running 10+ min, the stop = Stop-PimUpdaterHungExecution, one fix request each, kept in
# UpdateState hungStops. Prints nothing when nothing runs that long (the quick check stays ONE line). NEVER throws.
# NEVER-STARTED-RESTART-1 (SUP-2026-01221): -Restart (the 15-minute quick check ONLY; never the waiting quiesce of an update) also
# starts the job of a stopped never-started run ONCE again -- Schedule-trigger jobs only (read from the same jobs list; unreadable =
# none), bounded by UpdateState hungStops (once per run, a restart that never starts is left, at most 2 an hour per job). The start
# = Start-PimAcaJobExecution (empty body, ACA-START-OVERRIDE; jobs/start/action under the updater's Contributor on the install RG).
function Invoke-PimUpdaterNeverStartedScan {
    param([AllowEmptyString()][string]$Cs = '', [switch]$Restart)
    try {
        $nsRec = $null; if ("$Cs".Trim()) { try { $nsRec = Get-PimSqlSetting -ConnectionString $Cs -Name 'InstallNames' } catch { $nsRec = $null } }
        $nsExisting = $null; $nsSched = @()
        try {
            $nsList = Invoke-PimArm -Method GET -Path "/subscriptions/$sub/resourceGroups/$rg/providers/Microsoft.App/jobs" -ApiVersion $script:PimAcaApi; $nsExisting = @(@($nsList.value) | Where-Object { $_ } | ForEach-Object { "$($_.name)" })
            $nsSched = @(@($nsList.value) | Where-Object { $_ -and "$($_.properties.configuration.triggerType)" -eq 'Schedule' } | ForEach-Object { "$($_.name)" })
        } catch { $nsExisting = $null; $nsSched = @() }
        $nsJobs = @(Get-PimSchemaQuiesceJobNames -Record $nsRec -ManagerApp $managerApp -Existing $nsExisting -Self $selfJob)
        $nsRestart = @{}
        if ($Restart -and "$Cs".Trim()) {
            # the bounds need the stored history: unreadable = no restart (fail closed), the stop + report still happen
            $nsHist = $null
            try { $nsHist = @(Get-PimUpdateStateField -Object (Read-PimUpdateState -ConnectionString $Cs) -Key 'hungStops' | Where-Object { $_ }) } catch { $nsHist = $null }
            if ($null -ne $nsHist) {
                $nsRestart = @{ Restartable = @($nsSched | Where-Object { "$_" -ne "$selfJob" }); History = @($nsHist)
                                StartJob = { param($j) $sr = Start-PimAcaJobExecution -SubscriptionId $sub -ResourceGroup $rg -Name $j; if (-not $sr.ok) { throw "$($sr.reason)" }; "$($sr.execution)" } }
            } else { Say 'never-started check: the update state could not be read, so a never-started run is stopped but its job is not started again' 'DarkGray' }
        }
        $nsReport = $null
        if ("$Cs".Trim()) {
            $nsRepCs = "$Cs"
            $nsReport = { param($e) Register-PimNeverStartedReport -Entry $e -GetSetting { param($n) Get-PimSqlSettingRaw -ConnectionString $nsRepCs -Name $n } -SetSetting { param($n, $v) Set-PimSqlSetting -ConnectionString $nsRepCs -Name $n -ValueJson (ConvertTo-Json -InputObject $v -Depth 6 -Compress) } }
        }
        $ns = Invoke-PimNeverStartedScan -Jobs $nsJobs `
                -ReadExecutions { param($j) ConvertTo-PimUpdateNowExecutions -Items (Invoke-PimArm -Method GET -Path "/subscriptions/$sub/resourceGroups/$rg/providers/Microsoft.App/jobs/$j/executions" -ApiVersion $script:PimAcaApi) } `
                -ReadStart { param($j, $x) Get-PimUpdaterReplicaStartCounts -Job $j -Execution $x } `
                -StopExecution { param($j, $x) Stop-PimUpdaterHungExecution -Job $j -Execution $x } `
                -ReportRun $nsReport `
                -ReadLog { param($j, $x, $s) Get-PimUpdaterRunLogLines -Job $j -Execution $x -StartUtc $s } `
                @nsRestart   # JOB-RUN-LIMIT-FIX-1: a HUNG run (ROLL-HUNG-1's rule) is stopped every 15 min too; NEVER-STARTED-RESTART-1 only with -Restart
        foreach ($l in @($ns.lines)) { Say $l 'Yellow' }
        $nsAll = @(@($ns.stopped) + @($ns.stopFailed) | Where-Object { $_ })
        if ($nsAll.Count) {
            Save-PimUpdaterHungStops -Cs "$Cs" -Entries $nsAll
            foreach ($rp in @($ns.reports | Where-Object { $_ })) { Say "never-started check: the fix request $(if ($rp.registered) { "is filed ($($rp.id))" } else { "was not filed: $($rp.reason)" })" 'DarkGray' }
        }
        return $ns
    } catch { Say "never-started check: not run ($((("$($_.Exception.Message)") -split "`n")[0]))" 'DarkGray'; return $null }
}
# PLATFORM-EVENT-NOTICE-1 (framework v1, owner 2026-12-22; 3.1.105): every 15 minutes, read the PLATFORM'S OWN record -- the job
# environment's Container Apps system log, the same workspace and right as Get-PimUpdaterReplicaStartCounts (READ ONLY: two ARM
# GETs + one Log Analytics query) -- for the PIM job replicas Azure stopped in the last 6 hours (an eviction, maintenance, an
# outage), and keep them in pim.Settings PlatformStoppedRuns (24 h). The scheduler closes or re-labels those runs with cause
# 'platform' and the plain notice, and starts the job again once (PIM-JobLanes.ps1 Get-PimPlatformEventVerdict). No record = no
# platform cause (never a guess). Silent when there is nothing new. NEVER throws.
function Invoke-PimUpdaterPlatformEventScan {
    param([AllowEmptyString()][string]$Cs = '')
    if (-not "$Cs".Trim()) { return $null }
    try {
        $peRec = $null; try { $peRec = Get-PimSqlSetting -ConnectionString $Cs -Name 'InstallNames' } catch { $peRec = $null }
        $peExisting = $null
        try { $peList = Invoke-PimArm -Method GET -Path "/subscriptions/$sub/resourceGroups/$rg/providers/Microsoft.App/jobs" -ApiVersion $script:PimAcaApi; $peExisting = @(@($peList.value) | Where-Object { $_ } | ForEach-Object { "$($_.name)" }) } catch { $peExisting = $null }
        $peJobs = @(@(Get-PimSchemaQuiesceJobNames -Record $peRec -ManagerApp $managerApp -Existing $peExisting -Self $selfJob) | Where-Object { "$_".Trim() })
        if (-not $peJobs.Count) { return $null }
        if (-not $script:PimSqLogCid) {
            $peJ = Invoke-PimArm -Method GET -Path "/subscriptions/$sub/resourceGroups/$rg/providers/Microsoft.App/jobs/$($peJobs[0])" -ApiVersion $script:PimAcaApi
            $peE = Invoke-PimArm -Method GET -Path "$($peJ.properties.environmentId)" -ApiVersion $script:PimAcaApi
            $script:PimSqLogCid = "$($peE.properties.appLogsConfiguration.logAnalyticsConfiguration.customerId)".Trim()
        }
        if (-not $script:PimSqLogCid) { return $null }
        $peQ = "ContainerAppSystemLogs_CL | where TimeGenerated > ago(6h) and (Reason_s matches regex '(?i)evict|preempt|drain|maintenance|outage' or Log_s matches regex '(?i)evict|preempt|drain|maintenance|outage') | project TimeGenerated, ReplicaName_s, Reason_s, Log_s | take 500"
        $peR = Invoke-PimRest -Method POST -Url "https://api.loganalytics.io/v1/workspaces/$($script:PimSqLogCid)/query" -Resource 'https://api.loganalytics.io' -Body @{ query = $peQ; timespan = 'PT6H' }
        $peEvents = @(ConvertTo-PimPlatformEventRows -Rows @(@($peR.tables)[0].rows) -Jobs $peJobs)
        if (-not $peEvents.Count) { return $null }
        $pePrev = $null; $peRaw = Get-PimSqlSettingRaw -ConnectionString $Cs -Name (Get-PimPlatformEventSettingName)
        $peJson = if ($peRaw -and $peRaw.PSObject.Properties['ValueJson']) { "$($peRaw.ValueJson)" } elseif ($peRaw -is [string]) { $peRaw } else { '' }
        if ($peJson.Trim()) { $pePrev = $peJson | ConvertFrom-Json }
        $peKnown = Get-PimPlatformEvents -Record $pePrev
        $peNew = @($peEvents | Where-Object { -not $peKnown.ContainsKey("$($_.execution)") })
        if (-not $peNew.Count) { return $null }
        $peMerged = Merge-PimPlatformEventRecord -Previous $pePrev -Events $peEvents
        Set-PimSqlSetting -ConnectionString $Cs -Name (Get-PimPlatformEventSettingName) -ValueJson (ConvertTo-Json -InputObject $peMerged -Depth 4 -Compress)
        foreach ($pn in $peNew) { Say ("platform check: Azure stopped a run of {0} at {1:HH:mm} UTC ({2}) -- the job is started again once and the run report says so" -f "$($pn.job)", $pn.atUtc, "$($pn.kind)") 'Yellow' }
        return $peNew
    } catch { Say "platform check: not run ($((("$($_.Exception.Message)") -split "`n")[0]))" 'DarkGray'; return $null }
}
# ROLL-HUNG-1: each stop (or failed stop) in UpdateState 'hungStops' (read-modify-write; the outcome record carries it on), so
# the Jobs page and the heartbeat can show it. Best effort: never changes the update.
function Save-PimUpdaterHungStops {
    param([AllowEmptyString()][string]$Cs, [AllowNull()][object[]]$Entries)
    if (-not "$Cs".Trim() -or -not @($Entries | Where-Object { $_ }).Count) { return }
    try {
        $hsUs = Read-PimUpdateState -ConnectionString $Cs
        $hsH = [ordered]@{}; if ($hsUs -and $hsUs -isnot [string]) { foreach ($pp in $hsUs.PSObject.Properties) { $hsH[$pp.Name] = $pp.Value } }
        $hsList = @(Get-PimUpdateStateField -Object $hsUs -Key 'hungStops' | Where-Object { $_ })
        foreach ($e in @($Entries | Where-Object { $_ })) { $hsList = @(New-PimRollHungStopRecord -Previous $hsList -Entry $e) }
        $hsH['hungStops'] = @($hsList)
        $hsSaved = Save-PimUpdateState -ConnectionString $Cs -Record ([pscustomobject]$hsH)
        Say "schema quiesce: $(@($Entries).Count) hung run record(s) $(if ($hsSaved.ok) { 'kept in the update state' } else { "NOT kept ($($hsSaved.reason))" })" 'DarkGray'
    } catch { Say "schema quiesce: the hung run record was not kept ($((("$($_.Exception.Message)") -split "`n")[0]))" 'DarkGray' }
}
$script:PimForceEmptied = 0   # engine runs this forced update took out of the queue and has not given back yet
# UPDATE-NOW v4 (Invardia 2026-12-23): a forced update no longer empties the queue (the old UPDATE-NOW 2(a) "cancel the run and the
# queue" answer is replaced: it waits for the running runs instead), so nothing is taken out and the restore below has nothing to give back.
function Restore-PimUpdaterForceQueue {
    <# The runs taken out of the queue are never lost: an order that ended without a new version queues ONE full run, which covers them all. #>
    param([AllowEmptyString()][string]$Cs = '')
    if (-not $script:PimForceEmptied -or -not "$Cs".Trim()) { return }
    $rqCs = "$Cs"
    $rq = Add-PimUpdateNowFullRunTrigger -GetRaw { Get-PimSqlSettingRaw -ConnectionString $rqCs -Name 'SchedulerTriggers' } `
              -SetIfUnchanged { param($n, $e) Set-PimSqlSettingIfUnchanged -ConnectionString $rqCs -Name 'SchedulerTriggers' -NewValueJson $n -ExpectedValueJson $e } -Reason 'runs taken out of the queue by a forced update'
    if ($rq.ok) { $script:PimForceEmptied = 0 }
    Say "force: nothing was rolled -- $($rq.line)" $(if ($rq.ok) { 'Cyan' } else { 'Yellow' })
}
function Invoke-PimUpdaterForceWait {
    <#
      UPDATE-NOW v4 (Invardia 2026-12-23; owner: "running jobs will continue to run, as we rip and replace the image"): a FORCED
      update NEVER stops a running run and never empties the queue. It skips the window and goes first, then WAITS for the
      install's running PIM runs to end (engine/_shared/PIM-UpdateNow.ps1 Wait-PimUpdateNowForceRuns: GET only, bounded by
      Get-PimUpdateNowForceWaitSeconds). Still running at the end = "NOT updated: <job> still running": the caller does not start
      the update and does not mark the signal handled, so the next check tries again. The job set is EXACTLY the one the schema
      quiesce reads (Get-PimSchemaQuiesceJobNames: the install's PIM jobs, never this updater).
      (The separate hung-run stop of the quiesce, ROLL-HUNG-1, is a different rule and stays.)
    #>
    param([AllowEmptyString()][string]$Cs = '')
    # SHARED-IMAGE-JOB-ADOPT-1 (owner 2026-12-15): the approved version is the code that already runs (only an image may differ) --
    # nothing to wait for
    if ($script:PimUpdateForce -and $script:PimUpdateForce.sameCode) { Say 'force: the approved version is the code this install runs -- no run is waited for' 'DarkGray'; return @{ ok = $true; stillRunning = @(); line = 'the same code: nothing to wait for' } }
    $fsRec = $null; if ("$Cs".Trim()) { try { $fsRec = Get-PimSqlSetting -ConnectionString $Cs -Name 'InstallNames' } catch { $fsRec = $null } }
    $fsExisting = $null
    try { $fsList = Invoke-PimArm -Method GET -Path "/subscriptions/$sub/resourceGroups/$rg/providers/Microsoft.App/jobs" -ApiVersion $script:PimAcaApi; $fsExisting = @(@($fsList.value) | Where-Object { $_ } | ForEach-Object { "$($_.name)" }) } catch { $fsExisting = $null }
    $fsJobs = @(Get-PimSchemaQuiesceJobNames -Record $fsRec -ManagerApp $managerApp -Existing $fsExisting -Self $selfJob)
    $fsIds = @($fsJobs | Where-Object { "$_".Trim() -and "$_" -ne "$selfJob" } | ForEach-Object { "/subscriptions/$sub/resourceGroups/$rg/providers/Microsoft.App/jobs/$_" })
    # read only: the seam never writes (no stop, no cancel)
    $fsArm = { param($m, $p) if ($m -ne 'GET') { throw "the forced update never writes to a run ($m)" }; @(Invoke-PimArm -Method GET -Path $p -All) }
    $r = Wait-PimUpdateNowForceRuns -JobIds $fsIds -Arm $fsArm -ApiVersion $script:PimAcaApi
    Say "$($r.line) [$($fsIds.Count) job(s)]" $(if ($r.ok) { 'Cyan' } else { 'Yellow' })
    return $r
}

function Invoke-PimUpdaterSchemaQuiesce {
    <# -Once: ONE read, no wait, no hold (the as-built converge on a run that did not quiesce): go only when nothing runs. #>
    param([AllowEmptyString()][string]$Cs = '', [switch]$Once)
    # UPDATE-NOW v4 (2026-12-23): a forced update never stops a run here either -- a run that started since the force's wait is
    # waited for by this quiesce like any other run (only the hung-run rule ROLL-HUNG-1 below may stop one)
    # STUCK-RUN-TELEMETRY-1 (3): a run the platform never started is stopped BEFORE the quiesce reads the jobs, so it never holds a
    # roll (the waiting quiesce only; the one-read -Once check changes nothing)
    if (-not $Once) { $null = Invoke-PimUpdaterNeverStartedScan -Cs "$Cs" }
    $sqRec = $null; if ("$Cs".Trim()) { try { $sqRec = Get-PimSqlSetting -ConnectionString $Cs -Name 'InstallNames' } catch { $sqRec = $null } }
    $sqExisting = $null
    try { $sqList = Invoke-PimArm -Method GET -Path "/subscriptions/$sub/resourceGroups/$rg/providers/Microsoft.App/jobs" -ApiVersion $script:PimAcaApi; $sqExisting = @(@($sqList.value) | Where-Object { $_ } | ForEach-Object { "$($_.name)" }) } catch { $sqExisting = $null }
    $sqJobs = @(Get-PimSchemaQuiesceJobNames -Record $sqRec -ManagerApp $managerApp -Existing $sqExisting -Self $selfJob)
    $sqRead = { param($j) Invoke-PimArm -Method GET -Path "/subscriptions/$sub/resourceGroups/$rg/providers/Microsoft.App/jobs/$j/executions" -ApiVersion $script:PimAcaApi }
    $sqHold = $null
    if (-not $Once -and "$Cs".Trim()) { $sqHoldCs = "$Cs"; $sqHold = { param($r) Set-PimSqlSetting -ConnectionString $sqHoldCs -Name (Get-PimSchemaHoldSettingName) -ValueJson (ConvertTo-Json -InputObject $r -Compress) } }
    # ROLL-RETRY-1: a 15-minute RETRY of a held roll waits at most Get-PimUpdateRetryQuiesceWaitMinutes and never takes the
    # long-job extension -- the next 15-minute run is the next retry, so runs do not pile up (and never overlap: the retry
    # decision refuses while another updater execution runs).
    $sqRetry = [bool]($null -ne $script:PimUpdateRollRetry -and $script:PimUpdateRollRetry.retry)
    $sqMax = $(if ($Once) { 0 } elseif ($sqRetry) { (Get-PimUpdateRetryQuiesceWaitMinutes) * 60 } else { (Get-PimSchemaQuiesceWaitMinutes) * 60 })
    $sqLastLog = { param($j, $x) Get-PimUpdaterRunLastLogUtc -Job $j -Execution $x }   # SCHEMA-QUIESCE-LONG-SNAPSHOT (3): read only
    # ROLL-HUNG-1: the waiting quiesce (never the one-read -Once check) may stop ONE execution that is hung by the exact rule
    # (engine/_shared/PIM-SchemaQuiesce.ps1 Get-PimRollHungVerdict); one fix request each (register-once), no mail.
    $sqReadLog = $null; $sqStop = $null; $sqReport = $null
    if (-not $Once) {
        $sqReadLog = { param($j, $x, $s) Get-PimUpdaterRunLogLines -Job $j -Execution $x -StartUtc $s }
        $sqStop = { param($j, $x) Stop-PimUpdaterHungExecution -Job $j -Execution $x }
        if ("$Cs".Trim()) {
            $sqRepCs = "$Cs"
            $sqReport = { param($e) Register-PimRollHungReport -Entry $e -GetSetting { param($n) Get-PimSqlSettingRaw -ConnectionString $sqRepCs -Name $n } -SetSetting { param($n, $v) Set-PimSqlSetting -ConnectionString $sqRepCs -Name $n -ValueJson (ConvertTo-Json -InputObject $v -Depth 6 -Compress) } }
        }
    }
    $q = Invoke-PimSchemaQuiesce -Jobs $sqJobs -ReadExecutions $sqRead -SetHold $sqHold -By $selfJob -NoHold:$Once -MaxWaitSeconds $sqMax -NoLongWait:($Once -or $sqRetry) -LastLog $sqLastLog -ReadLog $sqReadLog -StopExecution $sqStop -ReportHung $sqReport -Log { param($l) Say $l 'DarkGray' }
    $sqHungAll = @(@($q.stopped) + @($q.stopFailed) | Where-Object { $_ })
    if ($sqHungAll.Count) {
        Save-PimUpdaterHungStops -Cs "$Cs" -Entries $sqHungAll
        foreach ($rp in @($q.reports | Where-Object { $_ })) { Say "schema quiesce: the stuck run fix request $(if ($rp.registered) { "is filed ($($rp.id))" } else { "was not filed: $($rp.reason)" })" 'DarkGray' }
    }
    if ($q.held) { $script:PimSchemaHoldCs = "$Cs" }
    if ($q.go -and -not $Once) { $script:PimSchemaQuiet = $true }
    if (-not $Once) { Say "$($q.line) [$($sqJobs.Count) job(s) read$(if ($null -eq $sqExisting) { ', the job list was not readable: every resolved name read' })]" $(if ($q.go) { 'DarkGray' } else { 'Yellow' }) }
    return $q
}

if (-not $sub -or -not $rg) {
    Say 'PIM_SubscriptionId and PIM_ResourceGroup are required -- refusing to guess which environment to roll.' 'Red'
    Send-PimUpdateOutcome -Action 'failed' -Outcome 'failed' -ErrorText 'PIM_SubscriptionId / PIM_ResourceGroup not set'
    exit 2
}
# ---- 0. §55 -- BUILD THE APPROVED VERSION IF THIS ENVIRONMENT HAS TO -----------------------------
# 🔴 THE UPDATER USED TO BE A ROLLER ONLY, AND THAT IS HALF A SOLUTION.
# It moved an environment onto an image SOMEBODY ELSE had put in its registry. For the three
# environments with a build host behind them that is a complete nightly cycle; for a customer with
# no VM, nothing ever puts an image there and the environment can never move. Framework DEPLOY-3.
#
# 🔑 `az acr build` NEVER BUILT LOCALLY -- it uploads source and the REGISTRY builds. So a
# container can do the same over four plain ARM/HTTPS calls with the identity it already has
# (PIM-AcrBuild.ps1), and each environment produces its own image in its own registry. Nothing has
# to distribute images between tenants, and no cross-tenant registry credential has to exist.
#
# 🔒 AND IT IS OFF UNTIL AN ENVIRONMENT IS GIVEN A SOURCE. With no PIM_UPDATE_SOURCE_URL this runs
# exactly as it did before -- roll to what the registry already holds. That is what lets this ship
# without touching the environments that already update themselves every night.
$srcUrlTpl   = "$($env:PIM_UPDATE_SOURCE_URL)".Trim()
$targetVer   = "$($env:PIM_UPDATE_TARGET_VERSION)".Trim()
$lastBuilt   = "$($env:PIM_UPDATE_LAST_BUILT)".Trim()
$lastBuiltGone = $false   # its image is no longer in the registry (read right before the pull): the plan and the download then build it again
$imageRepo   = $(if ("$($env:PIM_ImageRepo)".Trim()) { "$($env:PIM_ImageRepo)".Trim() } else { 'pim-manager' })

# Self-configuring: the Manager's CURRENT image already names this environment's registry and
# repository, so nothing has to be told them -- the same trick as inheriting the registry identity.
# 🪤 Get-PimAcaAppImage takes the APP OBJECT (-App), not subscription/group/name. Calling it with
# the wrong parameters threw a binding error that the catch below swallowed into "no registry", and
# the run then failed further on with "Cannot bind argument to parameter 'RegistryName' because it
# is an empty string" -- a message about the SYMPTOM, three steps from the cause. Measured on the
# first live run of §55.
$loginServer = ''
$resolveErr  = ''
$app = $null; $ref = $null
# an image by digest does not say its code, and the tag invardia-code-version ALONE is never believed (Get-PimIuCodeProof has the
# rules). What can prove it, read once per run: the image THIS execution started from + this image's VERSION file, and the
# install's recorded release (pim.Settings 'RunningRelease', written only when the code was proven). Not readable = no proof.
function Get-PimUpdaterCodeEvidence {
    param([AllowEmptyString()][string]$Image = '')
    $ev = @{ ManagerImage = $Image; OwnImage = ''; OwnVersion = ''; RecordVersion = ''; RecordUnread = $false }
    if ($Image -notmatch '@sha256:') { return $ev }
    $evVer = ''; try { $evVer = [IO.File]::ReadAllText((Join-Path $solRoot 'VERSION')).Trim() } catch { $evVer = '' }
    if ($null -eq $script:PimIuOwnImage) {
        $script:PimIuOwnImage = ''
        $evExec = "$([Environment]::GetEnvironmentVariable('CONTAINER_APP_JOB_EXECUTION_NAME'))".Trim()
        if ($evExec) {
            try {
                $evMine = @(Invoke-PimArm -Method GET -Path "/subscriptions/$sub/resourceGroups/$rg/providers/Microsoft.App/jobs/$selfJob/executions" -ApiVersion $script:PimAcaApi -All | Where-Object { "$($_.name)" -eq $evExec })[0]
                $evC = @($evMine.properties.template.containers | Where-Object { $_ })
                if ($evC.Count -eq 1) { $script:PimIuOwnImage = "$($evC[0].image)".Trim() }
            } catch { Say "shared image update: the image this run started from could not be read ($((("$($_.Exception.Message)") -split "`n")[0]))" 'DarkGray' }
        }
    }
    if ($null -eq $script:PimIuRecord) {
        $script:PimIuRecord = ''; $script:PimIuRecordUnread = $true   # until it was read: a failed read proves nothing either way
        try {
            $evCs = "$(Get-PimSqlConnectionString)".Trim()
            if ($evCs) { $evRaw = "$(Get-PimSqlSettingRaw -ConnectionString $evCs -Name 'RunningRelease')"; if ($evRaw.Trim()) { $script:PimIuRecord = "$(($evRaw | ConvertFrom-Json).version)".Trim() }; $script:PimIuRecordUnread = $false }
        } catch { Say "shared image update: the recorded release could not be read ($((("$($_.Exception.Message)") -split "`n")[0]))" 'DarkGray' }
    }
    $ev.OwnImage = "$($script:PimIuOwnImage)"; $ev.OwnVersion = $evVer; $ev.RecordVersion = "$($script:PimIuRecord)"; $ev.RecordUnread = [bool]$script:PimIuRecordUnread
    return $ev
}
# SHARED-IMAGE-JOB-ADOPT-1: the ONE switch for the PIM side of Invardia's shared image-update job (Test-PimIuAdoptOn): on from
# the first vendored tool version PIM runs at installs, PIM_IU_ADOPT=1 / 0 forces it. Off = every step it guards is skipped.
$script:PimIuAdopt = Test-PimIuAdoptOn -Value "$($env:PIM_IU_ADOPT)" -ToolVersion (Get-PimIuToolVersion)
$script:PimIuJob = $null; $script:PimIuKey = ''; $script:PimIuNote = ''; $script:PimIuState = ''; $script:PimIuDecided = $false; $script:PimIuPhaseHold = $false; $script:PimIuCorrected = @(); $script:PimIuRefused = ''; $script:PimIuSameCode = $false
$script:PimIuOwnImage = $null; $script:PimIuRecord = $null; $script:PimIuRecordUnread = $false; $script:PimIuOld = $null; $script:PimIuWaits = @(); $script:PimIuFloor = ''   # what proves the code of a Manager image by digest (Get-PimUpdaterCodeEvidence)
$script:PimIuKeep = ''; $script:PimIuKeepVersion = ''; $script:PimIuManagerImage = ''   # the Manager's image when this run started; kept as the target or not
$script:PimIuMidProofHold = $false   # the shared image job was between its swap and its proof: this run left the images -> recorded 'waiting', never ok
try {
    $app = Get-PimAcaApp -SubscriptionId $sub -ResourceGroup $rg -Name $managerApp
    # A LEFTOVER of the retired sign-in front (a second container) never stops the update: the Manager's container is the
    # one that is not the front (Get-PimAcaManagerContainer). The front itself is never built or rolled here any more.
    if (-not $container -and @(@($app.properties.template.containers) | Where-Object { $_ }).Count -gt 1) { $mcPick = Get-PimAcaManagerContainer -App $app -ContainerName ''; if ($mcPick) { $container = "$($mcPick.name)" } }
    $cur = Get-PimAcaAppImage -App $app -ContainerName $container
    $ref = Split-PimImageReference -Image "$cur"
    $script:PimIuManagerImage = "$cur"
    if ($ref) {
        $loginServer = $ref.loginServer
        if ($ref.repository) { $imageRepo = $ref.repository }
        # §71.43 -- what this environment was RUNNING when the update run started. Recorded so a
        # failed/no-op run still says which version it was looking at.
        # SHARED-IMAGE-JOB-ADOPT-1: with the adoption on, an image with no version tag (the shared job puts images on by digest)
        # is read from the Manager's invardia-code-version tag. Off = the image tag, as before.
        # Not proven = the version is NOT KNOWN (''): the plan is then measured against the highest code this install is known to have
        # had ($script:PimIuFloor) -- never a downgrade, and the next full run puts the approved release on by its version tag.
        $iuEv = @{}
        if ($script:PimIuAdopt) {
            $iuEv = Get-PimUpdaterCodeEvidence -Image "$cur"
            # only while the code is NOT known: beside a proven one a recorded release could only be wrong (and hold updates back)
            if (-not (Get-PimIuCodeProof -Tags $app.tags -ImageTag "$($ref.tag)" @iuEv).version) { $script:PimIuFloor = Get-PimIuCodeFloor -OwnVersion "$($iuEv.OwnVersion)" -RecordVersion "$($iuEv.RecordVersion)" }
        }
        if ($script:PimIuAdopt) { $script:PimRunningVersion = Get-PimIuRunningCodeVersion -Tags $app.tags -ImageTag "$($ref.tag)" -Adopt $true @iuEv; $ref.tag = "$($script:PimRunningVersion)" }
        else { $script:PimRunningVersion = "$($ref.tag)" }
    }
    else { $resolveErr = "the Manager's image ('$cur') names no registry" }
} catch { $resolveErr = "$($_.Exception.Message)" }
if ($resolveErr) { Say "  could not read this environment's registry from $managerApp`: $resolveErr" 'Yellow' }
# Framework 8.17 SignIn: the Manager's sign-in layer, read from the RUNNING app (the app above + its auth config), recorded
# in UpdateState so the heartbeat only reads it (the tick reads no ARM). A read that fails records nothing -- the last
# known layer is carried forward. Telemetry only: never changes or stops the update.
try {
    if ($app -and (Get-Command Get-PimSignInLayer -ErrorAction SilentlyContinue)) {
        $siAuth = $null; $siRead = $true
        try { $siAuth = Get-PimAcaAuthConfig -SubscriptionId $sub -ResourceGroup $rg -Name $managerApp }
        catch { if ("$($_.Exception.Message)" -notmatch '404|NotFound') { $siRead = $false } }
        $script:PimSignInLayer = Get-PimSignInLayer -App $app -AuthConfig $siAuth -AuthRead $siRead
    }
} catch { $script:PimSignInLayer = $null }

# A bare version is the modern pin -- one value, identical in every environment. A full image
# reference (PIM_UPDATE_TARGET_IMAGE) is still honoured so nothing already deployed changes meaning.
if (-not $targetVer -and $targetImg) {
    $tref = Split-PimImageReference -Image $targetImg
    if ($tref -and $tref.tag) { $targetVer = $tref.tag }
}

# ---- §60 -- WHAT DOES THIS RING APPROVE? ---------------------------------------------------------
# 🔴 THERE IS NEVER A PUSH TO 1000 CUSTOMERS. The pin has always been the ring enforcement point --
# an environment moves only to the version it is pinned to -- but the pin was PUSHED, so "release
# to ring 2" meant editing every ring-2 environment. That is the same shape as rotating a shared
# credential by touching every holder, and it does not exist at fleet scale.
# 🔑 So the environment READS what its ring approves, from one file beside the source archives,
# using the credential it already holds. Releasing to a ring becomes editing that one file.
# 🔒 THE RING WINS over a locally-set version when a ring is configured -- otherwise adopting the
# channel would require first clearing a pin on every environment, which is the push we are
# removing. To freeze ONE environment, set PIM_UPDATE_HOLD=1; that is an explicit, visible decision
# rather than a stale pin nobody remembers setting.
$ring = "$($env:PIM_UPDATE_RING)".Trim()
# §95.4 -- a Pro install whose updates come from Invardia's update platform (Deploy-PimUpdateJob -UpdateSource Invardia).
# PIM decides the release (framework GOVERNANCE Rule -1); Invardia signs and serves the manifest PIM published for the
# environment's ring (today that ring is still set at Invardia -- moving to this environment's own ring, framework
# UPDATE-1.7). Everything after the version is known -- build, schema, roll, verify, rollback -- is this job's own,
# unchanged. PIM-InvardiaUpdate.ps1 has the rules.
$updSource = "$($env:PIM_UPDATE_SOURCE)".Trim().ToLowerInvariant()
# UPDATER-DOWNGRADE-OVERRIDE-1 (3.1.105, security): the old PIM_UPDATE_ALLOW_DOWNGRADE opt-in is gone. Anyone who can set a variable on
# the update job could move an install back to an older (weaker) release; only Invardia's SIGNED rollback marker moves it back now.
# Said on EVERY run that has it set, whatever the update source (review A6/B8).
if ("$($env:PIM_UPDATE_ALLOW_DOWNGRADE)".Trim()) { Say 'downgrade override ignored - only a signed rollback marker moves back' 'Yellow' }
$script:PimInvardiaContext = ''; $script:PimInvardiaSequence = 0; $script:PimInvardiaApplied = 0; $script:PimInvardiaAhead = $false
$script:PimTargetBaseline = $null; $script:PimTargetBaselineVersion = ''   # R5-02: the signed release's desired-state fingerprint
# R5-02 + DATA-IN-SQL-1: the building run keeps that fingerprint in the install's pim.Settings 'UpdateLastBuiltBaseline' (never an
# environment value on this job); a later roll-only run reads it back. Neither ever throws: a store that cannot be written is a
# log line; a store that cannot be read is "cannot tell" at the gate.
function Save-PimUpdaterLastBuiltBaseline {
    param([string]$Version, $Baseline)
    $rec = New-PimLastBuiltBaselineRecord -Version $Version -Baseline $Baseline
    if (-not $rec) { return }
    $cs = ''; try { $cs = "$(Get-PimSqlConnectionString)" } catch { $cs = '' }
    if (-not $cs.Trim()) { Say '  desired-state fingerprint: no store to record it in (a later roll-only run cannot tell)' 'DarkGray'; return }
    try {
        Set-PimSqlSetting -ConnectionString $cs -Name (Get-PimLastBuiltBaselineSettingName) -ValueJson (ConvertTo-Json -Compress -InputObject $rec)
        Say "  desired-state fingerprint of $Version recorded in the store" 'DarkGray'
    } catch { Say "  desired-state fingerprint NOT recorded (a later roll-only run cannot tell): $($_.Exception.Message)" 'Yellow' }
}
function Read-PimUpdaterLastBuiltBaseline {
    <# -> @{ ok; stamp }: ok = $false when the store could not be read (the gate then says cannot tell). #>
    $cs = ''; try { $cs = "$(Get-PimSqlConnectionString)" } catch { $cs = '' }
    if (-not $cs.Trim()) { return @{ ok = $false; stamp = '' } }
    try { return @{ ok = $true; stamp = (ConvertFrom-PimLastBuiltBaselineRecord -Json (Get-PimSqlSettingRaw -ConnectionString $cs -Name (Get-PimLastBuiltBaselineSettingName))) } }
    catch { return @{ ok = $false; stamp = '' } }
}
$script:PimInvardiaManifest = $null  # COMMUNITY-IMAGE-PATCH-1 (b): the verified signed manifest of this run's pull (Pro or Community)
$script:PimInvardiaRollbackMarked = $false   # ROLLBACK-MARKER-1: that signed manifest carries "rollback": true (Test-PimInvardiaSignedRollback)
# SEC-95 (SECAUDIT-1, the cloud updater's half): WHICH source this run may read (PIM-UpdateSource.ps1 Resolve-PimUpdateSourceMode).
# UPDATE-SIGNED-ONLY-1 (owner 2026-11-24): Invardia (signed, Pro or Community) is the ONLY source. The unsigned storage
# container (PIM_UPDATE_SOURCE=pim-src / blob) was removed: it is REFUSED below, like a container ADDRESS without a source
# (no fallback from Invardia to a container, ever) -- nothing is fetched and nothing moves.
$srcMode = Resolve-PimUpdateSourceMode -Source $updSource -SourceUrlTemplate $srcUrlTpl
if ($srcMode.mode -eq 'invardia-community' -and -not $updSource) { $updSource = 'invardia-community' }
elseif ($srcMode.mode -eq 'invardia' -and -not $updSource) { $updSource = 'invardia' }
Say $srcMode.line 'DarkGray'

# ---- framework 8.18 UPDATE-NOW -- WHICH KIND OF EXECUTION IS THIS? (engine/_shared/PIM-UpdateNow.ps1 has the rules) ------
# The cron is every 15 minutes once UPDATE NOW is on (PIM_UPDATE_NIGHTLY_UTC keeps the nightly time). The nightly slot and
# a hand-started execution run the normal update EXACTLY as before; every other scheduled execution is a seconds-long
# signal check that exits 0 with one line -- unless the signal says "now" for a version THIS RING approves, and then the
# normal update below runs in this execution. No PIM_UPDATE_NIGHTLY_UTC (an install not converged yet) = 'legacy': a
# full run, as before. Nothing here can fail the run: an unreadable signal, store or execution list = "no signal".
function Get-PimUpdaterStoreCsHealed {
    # The store's connection string (the job's own, else the Manager's -- the test-tenant shape, same self-heal as below).
    $c = $null; try { $c = Get-PimSqlConnectionString } catch { $c = $null }
    if (-not "$c".Trim()) {
        try {
            $heal = Resolve-PimUpdaterStoreSettings -JobServer "$($global:PIM_SqlServer)" -JobDatabase "$($global:PIM_SqlDatabase)" `
                        -ManagerStore (Get-PimAcaStoreSettings -Resource $app) -ManagerApp $managerApp
            if ($heal.source -eq 'manager' -and "$($heal.server)".Trim()) {
                Set-Variable -Name 'PIM_SqlServer' -Scope Global -Value "$($heal.server)"
                if ("$($heal.database)".Trim()) { Set-Variable -Name 'PIM_SqlDatabase' -Scope Global -Value "$($heal.database)" }
                try { $c = Get-PimSqlConnectionString } catch { $c = $null }
            }
        } catch { }
    }
    return $c
}
# ---- UPDATES-SWITCH-WORKS-1 (3.1.97, framework UPDATE-1.6 (g)) -- THE CUSTOMER'S UPDATES SWITCH, FOR EVERY PATH OF THIS RUN ---------
# Read once per execution, the first time a version could move. PIM-UpdateNow.ps1 has the rules (Get-PimUpdateSwitchDecision).
$script:PimUpdateSwitchState = $null   # this run's one read
$script:PimUpdateBegun = ''            # the version whose database step had started here, by a run that never ended
$script:PimUpdateBegunUtc = $null      # ...and when
$script:PimUpdateBegunOwn = $false     # this run carries that update on (or began one): its end clears the mark
$script:PimUpdatesSwitch = $null       # the decision that kept this run on the running version ($null = none)
function Get-PimUpdaterSwitchState {
    if ($null -ne $script:PimUpdateSwitchState) { return $script:PimUpdateSwitchState }
    $swCs = $null; try { $swCs = Get-PimUpdaterStoreCsHealed } catch { $swCs = $null }
    # UPDATE-1 (Invardia ruling 2026-12-19): every stored OFF counts; the marks row only says who set it
    $script:PimUpdateSwitchState = Get-PimUpdateSwitchState -Read $(if ("$swCs".Trim()) { { Get-PimSqlSettingRaw -ConnectionString $swCs -Name 'FeatureGates' } } else { $null }) `
                                       -ReadMarks $(if ("$swCs".Trim()) { { Get-PimSqlSettingRaw -ConnectionString $swCs -Name (Get-PimUpdateSwitchMarkSetting) } } else { $null })
    if (@($script:PimUpdateSwitchState.unmarked).Count -and "$(if ($unKind) { $unKind.kind })" -ne 'quick') {   # the 15-minute check stays one line
        Say "updates switch: $(@($script:PimUpdateSwitchState.unmarked) -join ', ') is stored off; who switched it off is not known -- it counts all the same (PIM Manager > Settings shows it)" 'Yellow'
    }
    if ("$swCs".Trim()) {
        try {
            $bg = ConvertFrom-PimUpdateNowStored (Get-PimSqlSetting -ConnectionString $swCs -Name 'UpdateBegun')
            $bgAt = ConvertTo-PimUpdateNowUtc (Get-PimUpdateNowField $bg 'atUtc')
            # a time ahead of now counts for nothing (five minutes for a clock that differs): it would never end
            $bgMin = $(if ($null -ne $bgAt) { ([datetime]::UtcNow - $bgAt).TotalMinutes } else { [double]::MaxValue })
            if ($bgMin -ge -5 -and $bgMin -lt 2880) { $script:PimUpdateBegun = "$(Get-PimUpdateNowField $bg 'version')".Trim(); $script:PimUpdateBegunUtc = $bgAt }
        } catch { $script:PimUpdateBegun = '' }
    }
    return $script:PimUpdateSwitchState
}
function Test-PimUpdaterTellsUpdatesOff {
    <# SEC-LANE-OFFER-2 (UPDATE-1.6 (g)): does this run's update call say that updates are switched off here? A switch that cannot be read is
       never said to be off, and never stops the run (the gate judges the switch by itself). #>
    try {
        $tuSw = Get-PimUpdaterSwitchState   # it also reads which update has begun here ($script:PimUpdateBegun)
        return [bool](Test-PimFeatureUpdatesOffTold -State $tuSw -RunningVersion "$($script:PimRunningVersion)" -BegunVersion "$($script:PimUpdateBegun)" -Forced ([bool]$script:PimUpdateForce))
    } catch { Say "updates switch: not read for the update call ($((("$($_.Exception.Message)") -split "`n")[0])) -- the run goes on" 'Yellow'; return $false }
}
function Get-PimUpdaterSwitchVerdict {
    # -Lane: Get-PimUpdateManifestLane of the VERIFIED manifest of -Version ('' = feature). A security release is never stopped.
    # -SignedRollback: that manifest carries the signed rollback mark; it passes only from a version taken here as a security release.
    param([AllowEmptyString()][string]$Version = '', [bool]$Rollback = $false, [AllowEmptyString()][string]$Lane = '', [bool]$SignedRollback = $false)
    $vs = Get-PimUpdaterSwitchState
    $vt = @(); if ($SignedRollback) { try { $vt = @(Get-PimSecurityTakenVersion -Stored (Get-PimSqlSettingRaw -ConnectionString (Get-PimUpdaterStoreCsHealed) -Name (Get-PimSecurityTakenSetting))) } catch { $vt = @() } }
    return (Get-PimUpdateSwitchDecision -State $vs -TargetVersion $Version -RunningVersion "$($script:PimRunningVersion)" -Forced ([bool]$script:PimUpdateForce) -Rollback $Rollback -BegunVersion $script:PimUpdateBegun -Lane $Lane -SignedRollback $SignedRollback -SecurityTaken $vt)
}
# ---- UPDATE-WAY-BACK-1 (decided by Invardia 2026-12-29) -- A VERSION THAT STOPS WORKING LATER ------------------------------------------
# The version before it comes back by itself: its image when the registry still has it, else its signed release fetched again and built
# (PIM-InvardiaUpdate.ps1 has the rules). The broken version is written down first and not taken again by itself (PIM-UpdateNow.ps1).
$script:PimWayBack = $null      # this run goes back: @{ from; to; why }
$script:PimSettingsNotTaken = ''
$script:PimBrokenHold = $null   # this run keeps the version that runs: the one offered stopped working here before
function Read-PimUpdaterBroken {
    $rbCs = "$(Get-PimUpdaterStoreCsHealed)"
    try { if (-not $rbCs.Trim()) { throw 'no store' }; return (ConvertFrom-PimUpdateBroken -Stored (Get-PimSqlSettingRaw -ConnectionString $rbCs -Name (Get-PimUpdateBrokenSetting))) }
    catch { Say "  which version stopped working here before could not be read ($((("$($_.Exception.Message)") -split "`n")[0]))" 'Yellow'; $rbN = ConvertFrom-PimUpdateBroken -Stored ''; $rbN.read = $false; return $rbN }
}
function Get-PimUpdaterBrokenHold {
    <# Is -Version the one that stopped working here, so that this run leaves it out? A person who asks for it AT THIS installation gets it. #>
    param([AllowEmptyString()][string]$Version = '', [int]$Sequence = 0)
    $bhAsk = [bool]($script:PimUpdateForce -or ($script:PimUpdateNowSignal -and $script:PimUpdateNowSignal.updateNow -and "$($script:PimUpdateNowSignal.scope)" -eq 'environment'))
    return (Get-PimUpdateBrokenHold -Record (Read-PimUpdaterBroken) -TargetVersion $Version -Sequence $Sequence -RunningVersion "$($script:PimRunningVersion)" -Asked $bhAsk)
}
function Save-PimUpdaterBroken {
    <# -Set over what is stored. $true = written. #>
    param([Parameter(Mandatory)][hashtable]$Set)
    try {
        $sbR = Read-PimUpdaterBroken; $sbO = [ordered]@{}
        foreach ($k in 'version', 'sequence', 'wentBackTo', 'why', 'retry', 'triedUtc', 'noticeKey', 'noticeUtc') { $sbO[$k] = $(if ($Set.ContainsKey($k)) { $Set[$k] } else { $sbR[$k] }) }
        Set-PimSqlSetting -ConnectionString "$(Get-PimUpdaterStoreCsHealed)" -Name (Get-PimUpdateBrokenSetting) -ValueJson (ConvertTo-Json -InputObject $sbO -Compress)
        return $true
    } catch { Say "  could not be written down: $((("$($_.Exception.Message)") -split "`n")[0])" 'Yellow'; return $false }
}
function Test-PimUpdaterMayGoBack {
    <# '' = this earlier image may be put back, else why not. -Leaving: the version that is left and that was in use here (Get-PimUpdateWayBackDecision). #>
    param([AllowEmptyString()][string]$Image = '', [AllowEmptyString()][string]$Leaving = '')
    $mgV = "$((Split-PimImageReference -Image $Image).tag)".Trim()
    # an image without a version is a newer Microsoft image under some code: known when it is the one this run started on
    if ($mgV -notmatch '^\d+\.\d+\.\d+' -and $Image -and $Image -ceq "$(Get-PimAcaAppImage -App $app -ContainerName $container)") { $mgV = "$($script:PimRunningVersion)".Trim() }
    $mgB = Read-PimUpdaterBroken
    if ($mgV -notmatch '^\d+\.\d+\.\d+') {
        # its version is not known: only where nothing was ever taken back and nothing broke
        $mgK = Get-PimSignedReleaseKept -Stored (Get-PimSqlSettingRaw -ConnectionString "$(Get-PimUpdaterStoreCsHealed)" -Name (Get-PimSignedReleasesKeptSetting))
        return $(if (-not $Leaving -and $mgB.read -and -not $mgB.version -and $mgK.read -and -not $mgK.missing -and -not $mgK.lost -and -not @($mgK.entries | Where-Object { $_.rollback }).Count) { '' } else { 'which version that image is could not be read' })
    }
    if (-not $mgB.read) { return 'which version stopped working here before could not be read' }
    if ($mgB.version -and $mgB.version -ceq $mgV) { return "version $mgV stopped working here before" }
    $mgRing = -1; if (-not [int]::TryParse("$ring", [ref]$mgRing)) { $mgRing = -1 }
    $mgD = Get-PimUpdateWayBackDecision -Version $mgV -Stored (Get-PimSqlSettingRaw -ConnectionString "$(Get-PimUpdaterStoreCsHealed)" -Name (Get-PimSignedReleasesKeptSetting)) -Kind $(if ($updSource -eq 'invardia-community') { 'community' } else { 'code' }) -Ring $mgRing -Leaving $Leaving
    return "$($mgD.why)"
}
function Save-PimUpdaterFirstStart {
    <# Write down how a new version started here: -CameUp = its page answered healthy, else it did not start and the version before is back. The third time in a row
       it is left out like a version that broke (Get-PimUpdaterBrokenHold), and that is mailed. -Trying = it is about to be put on: a run that is stopped after this
       leaves that word behind, and the next run then counts the version as in use. Returns what to add to the text of the run. Never throws. #>
    param([Parameter(Mandatory)][string]$Version, [switch]$CameUp, [switch]$Trying, [string]$BackTo = "$($script:PimRunningVersion)")   # -BackTo: the version that runs again
    if ($script:PimWayBack -or -not (Get-PimUpdateCodeVersion $Version)) { return '' }
    try {
        $fsCs = "$(Get-PimUpdaterStoreCsHealed)"
        $fsWas = ConvertFrom-PimUpdateFirstStart -Stored (Get-PimSqlSettingRaw -ConnectionString $fsCs -Name (Get-PimUpdateFirstStartSetting))
        if (($CameUp -or $Trying) -and $fsWas.read -and $fsWas.cameUp -and $fsWas.version -ceq $Version) { return '' }   # written down already
        $fsN = Add-PimUpdateFirstStart -Record $fsWas -Version $Version -Sequence ([int]$script:PimInvardiaSequence) -CameUp:$CameUp -Trying:$Trying
        Set-PimSqlSetting -ConnectionString $fsCs -Name (Get-PimUpdateFirstStartSetting) -ValueJson (ConvertTo-Json -InputObject $fsN -Compress)
        if ($CameUp -or $Trying) { return '' }
        $fsMax = Get-PimUpdateFirstStartMax
        if ($fsN.failed -lt $fsMax) { return " Version $BackTo runs again. Version $Version is tried again at the next planned update (try $($fsN.failed) of $fsMax)." }
        if (-not (Save-PimUpdaterBroken -Set @{ version = $Version; sequence = [int]$script:PimInvardiaSequence; wentBackTo = $BackTo; why = "it did not start here $fsMax times in a row"; retry = $false; triedUtc = [datetime]::UtcNow.ToString('o') })) { return '' }
        $fsText = "Version $Version of PIM Manager did not start here $fsMax times in a row, so it is not tried again by itself. PIM Manager runs version $BackTo. The next newer version is installed as usual."
        Send-PimUpdaterNotice -Key "$Version|start" -Title "Version $Version of PIM Manager could not be installed" -Detail $fsText
        return " $fsText"
    } catch { Say "  how version $Version started could not be written down ($((("$($_.Exception.Message)") -split "`n")[0]))" 'Yellow'; return '' }
}
function Send-PimUpdaterNotice {
    <# One audit row and one mail to the people who get alerts (the engine sends it), once a day for the same matter. Never throws. #>
    param([Parameter(Mandatory)][string]$Key, [Parameter(Mandatory)][string]$Title, [Parameter(Mandatory)][string]$Detail, [string]$Todo = '', [string]$Result = 'failed')
    try {
        $noR = Read-PimUpdaterBroken; $noAt = ConvertTo-PimUpdateNowUtc $noR.noticeUtc
        if ($noR.noticeKey -ceq $Key -and $null -ne $noAt -and ([datetime]::UtcNow - $noAt).TotalHours -lt 20) { return }
        $noCs = "$(Get-PimUpdaterStoreCsHealed)"; $noBy = $(if ("$selfJob".Trim()) { "$selfJob" } else { 'updater' }); $noUtc = [datetime]::UtcNow.ToString('o')
        Write-PimSqlAuditEvent -ConnectionString $noCs -Actor $noBy -ActorSource 'update' -Action 'update.way-back' -Target "version $($script:PimRunningVersion)" -After @{ title = $Title; detail = $Detail } -Result $Result
        $noCh = New-PimChange -Entity 'PIM-Action-NotifyMail' -Key ('alert-notice|update-way-back|' + [guid]::NewGuid().ToString('N').Substring(0, 8)) -Op 'Update' -Kind 'Action' -Origin 'Authorised' -By $noBy `
                    -Justification "mail 'alert-notice' (update) raised by the update run; the engine sends it" -Payload ([pscustomobject][ordered]@{
                type = 'notify-mail'; mailType = 'alert-notice'; recipientsFrom = 'alerting'; recipients = @(); attachments = @(); event = 'engine-failure'; raisedBy = $noBy; raisedUtc = $noUtc
                tokens = [ordered]@{ AlertTitle = $Title; AlertEvent = 'engine-failure'; AlertDetail = $Detail; AlertTab = 'settings'; AlertHeadline = $Title; AlertAction = $Todo
                    AlertWho = $(if ($Todo) { 'Customer' } else { 'Nobody' }); AlertStatus = 'Warning'; AlertProblem = $Detail; AlertTodo = $Todo; AlertAct = $(if ($Todo) { '' } else { 'No' }) } })
        Add-PimSqlQueueChange -ConnectionString $noCs -Change $noCh
        $noCm = @(Set-PimSqlQueueCommitted -ConnectionString $noCs -Ids @("$($noCh.id)") -By $noBy)
        if (-not @($noCm | Where-Object { $_.committed }).Count) { throw 'the mail was not queued' }
        [void](Save-PimUpdaterBroken -Set @{ noticeKey = $Key; noticeUtc = $noUtc })
    } catch { Say "  the message about it could not be sent ($((("$($_.Exception.Message)") -split "`n")[0])) -- tried again at the next run" 'Yellow' }
}
function Test-PimUpdaterManagerHealthy {
    # Healthy = the app provisioned AND has an active revision the platform reports as running.
    # 🪤 'Running' is NOT the only healthy value: a scaled app reports RunningAtMaxScale, and an
    # app at min-replicas 0 with no traffic reports neither. Treat only the explicitly bad ones as
    # bad, or this check fails every healthy scale-to-zero environment at 03:00.
    # R5-07 (review round 1): a revision still Activating / Processing is NOT healthy yet -- waited for (at most 3 min, every
    # 15 s), and still starting at the end = not healthy (Get-PimAcaRevisionHealthVerdict).
    $hv = 'starting'
    foreach ($hcTry in 1..13) {
        $rev = Get-PimAcaActiveRevision -SubscriptionId $sub -ResourceGroup $rg -Name $managerApp
        if (-not $rev) { return $false }
        $hv = Get-PimAcaRevisionHealthVerdict -RunningState "$($rev.properties.runningState)"
        if ($hv -ne 'starting') { break }
        if ($hcTry -lt 13) { Start-Sleep -Seconds 15 }
    }
    return ($hv -eq 'healthy')
}
function Get-PimUpdaterBrokenLook {
    <# Did the version that runs work here before, and is it SEEN that it does not work now? $null = no (or a newer version comes now, which replaces it;
       an update that never finished has its own way back, in the roll). -> @{ image; why } #>
    param([AllowEmptyString()][string]$PlanVersion = '')
    $blRun = Get-PimUpdateCodeVersion "$($script:PimRunningVersion)"; $blTo = Get-PimUpdateCodeVersion $PlanVersion
    if (-not $blRun -or -not $app -or ($blTo -and (Compare-PimReleaseVersion $blTo $blRun) -gt 0)) { return $null }
    $blSt = $null; try { $blSt = Read-PimUpdateState -ConnectionString "$(Get-PimUpdaterStoreCsHealed)" } catch { $blSt = $null }
    $blImg = "$(Get-PimAcaAppImage -App $app -ContainerName $container)"
    if (-not $blImg) { return $null }
    # an update writes down the whole image it put on, a quiet night only the version
    $blGood = "$(Get-PimUpdateStateField -Object $blSt -Key 'lastSuccessVersion')".Trim()
    if ($blGood -cne $blImg -and (Get-PimUpdateCodeVersion (ConvertTo-PimUpdateStateVersion $blGood)) -ne $blRun -and (Get-PimUpdateCodeVersion (Read-PimUpdaterBroken).wentBackTo) -ne $blRun) { return $null }
    try { $blL = Invoke-PimAcaRoll -SubscriptionId $sub -ResourceGroup $rg -Name $managerApp -Image $blImg -ContainerName $container -TimeoutSeconds 300 -LookOnly -HealthCheck { Test-PimUpdaterManagerHealthy } }
    catch { Say "  whether PIM Manager works could not be read ($((("$($_.Exception.Message)") -split "`n")[0]))" 'Yellow'; return $null }
    if ("$($blL['settingsNotTaken'])") { $script:PimSettingsNotTaken = "$($blL['settingsNotTaken'])" }
    if (-not $blL.broken) { return $null }
    return @{ image = $blImg; why = ("$($blL.reason)" -split "`n")[0] }
}
function Resolve-PimUpdaterWayBack {
    <# What brings the version before back -> @{ plan (as Get-PimUpdateSourcePlan's; $null = nothing does); version; context; why; retry }. retry = trying again helps. #>
    param([Parameter(Mandatory)][hashtable]$Look)
    $o = @{ plan = $null; version = ''; context = ''; why = ''; retry = $false }
    try {
        $wtN = Get-PimAcaPreviousImageTags; $wtWas = "$(Get-PimIuTagValue -Tags $app.tags -Name $wtN.image)".Trim(); $wtFor = "$(Get-PimIuTagValue -Tags $app.tags -Name $wtN.for)".Trim()
        # the note counts while the same code runs, also when Microsoft's part of the image was renewed since
        if (-not $wtWas -or (Get-PimUpdateCodeVersion "$((Split-PimImageReference -Image $wtFor).tag)") -ne (Get-PimUpdateCodeVersion "$($script:PimRunningVersion)")) {
            $wtP = Get-PimAcaPreviousImage -SubscriptionId $sub -ResourceGroup $rg -Name $managerApp -App $app -Image $Look.image -ContainerName $container
            $wtWas = "$($wtP.image)"; if (-not $wtWas) { $o.why = "which version ran before is not known ($($wtP.why))"; return $o }
        }
        $wtV = "$((Split-PimImageReference -Image $wtWas).tag)".Trim(); $o.version = $wtV
        if (-not (Get-PimUpdateCodeVersion $wtV)) { $o.why = 'which version ran before is not known'; return $o }
        if ((Compare-PimReleaseVersion $wtV "$($script:PimRunningVersion)") -ge 0) { $o.why = "the version that ran before it ($wtV) is not an earlier one"; return $o }
        $wtNo = Test-PimUpdaterMayGoBack -Image $wtWas; if ($wtNo) { $o.why = $wtNo; return $o }
        $wtKind = $(if ($updSource -eq 'invardia-community') { 'community' } else { 'code' })
        $wtD = Get-PimUpdateWayBackDecision -Version $wtV -Stored (Get-PimSqlSettingRaw -ConnectionString "$(Get-PimUpdaterStoreCsHealed)" -Name (Get-PimSignedReleasesKeptSetting)) -Kind $wtKind -Ring ([int]"$ring") -Leaving "$($script:PimRunningVersion)"
        if (-not $wtD.ok) { $o.why = "$($wtD.why)"; return $o }
        $wtImg = "$loginServer/${imageRepo}:$wtV"
        $wtR = Resolve-PimLastBuiltVersion -LastBuiltVersion $wtV -LoginServer $loginServer -Repository $imageRepo
        # by its fingerprint, never by its name alone: a name in the registry can stand on another image by now
        $wtSame = [bool]($wtR.version -and -not $wtR.detail -and (Test-PimUpdateWorkedImage -Stored (Get-PimSqlSettingRaw -ConnectionString "$(Get-PimUpdaterStoreCsHealed)" -Name (Get-PimUpdateWorkedImagesSetting)) -Version $wtV -Digest (Get-PimRegistryTagDigest -Version $wtV -LoginServer $loginServer -Repository $imageRepo)))
        if ($wtSame) { $o.plan = @{ action = 'roll'; version = $wtV; image = $wtImg; reason = "back to $wtV, which is still in the registry" }; return $o }
        if (-not $wtD.verified) { $o.why = "$(if ($wtR.version) { 'it is not certain that its image is still the one that worked here' } else { 'its image is gone' }), and its signed release was not kept here (an installation keeps it from version 3.1.121 on)"; return $o }
        $wtS = Get-PimUpdateWayBackSource -Verified $wtD.verified -Kind $wtKind -BaseUrl "$invBase" -InstallKey "$invKey" -InstallId "$invId" -Retry ([bool]$script:PimInvardiaRetryOn)
        if (-not $wtS.ok) { $o.why = "version $wtV could not be fetched again: $($wtS.reason)"; $o.retry = $true; return $o }
        $o.context = $wtS.contextPath; $o.plan = @{ action = 'build'; version = $wtV; image = $wtImg; reason = "back to ${wtV}: its signed release was fetched again" }
    } catch { $o.plan = $null; $o.retry = $true; $o.why = "the version before could not be looked up ($((("$($_.Exception.Message)") -split "`n")[0]))" }
    return $o
}
function Stop-PimUpdaterNoAnswer {
    <# A run that ends because Invardia gave no usable answer looks at the page first: a page that is down is said and mailed, whatever the answer was. '' = the page is not seen to be down. #>
    param([Parameter(Mandatory)][string]$Why)
    if (-not (Get-PimUpdaterBrokenLook)) { return '' }
    return (Stop-PimUpdaterNoWayBack -Why "Invardia gave no usable answer ($Why)" -Retry $true -Sequence ([int]$script:PimInvardiaApplied))
}
function Send-PimUpdaterNotBack {
    # The page does not work on -Version and the version before was not put back (-Reason: the roll's own words): said the same night
    param([Parameter(Mandatory)][string]$Version, [AllowEmptyString()][string]$Reason = '')
    if ($Reason -notmatch 'NOT put back|ROLLBACK FAILED|FAILED \(') { return }
    Send-PimUpdaterNotice -Key "$Version||roll" -Title 'PIM Manager does not work, and the version before is not back' -Detail "Version $Version of PIM Manager does not work here: $((($Reason) -split "`n")[0]). The update tries again by itself every night."
}
function Stop-PimUpdaterNoWayBack {
    <# The version that runs does not work and the version before does not come back in this run: write it down, say it, mail it. Returns the text for the record. #>
    param([AllowEmptyString()][string]$Version = '', [Parameter(Mandatory)][string]$Why, [bool]$Retry = $false, [int]$Sequence = 0)
    $nbRun = "$($script:PimRunningVersion)"
    $nbSet = @{ why = $Why; retry = $Retry; triedUtc = [datetime]::UtcNow.ToString('o') }
    # an installation that went back and whose earlier version breaks too: the version it came from stays the one that is left out
    if (-not $nbRun -or (Read-PimUpdaterBroken).wentBackTo -cne $nbRun) { $nbSet['version'] = $nbRun; $nbSet['sequence'] = $Sequence; $nbSet['wentBackTo'] = '' }
    [void](Save-PimUpdaterBroken -Set $nbSet)
    $nbText = "Version $nbRun of PIM Manager does not work here any more, and $(if ($Version) { "version $Version, which ran before it," } else { 'the version before it' }) was not put back: $Why."
    Say $nbText 'Red'
    # a run of its own at Invardia, which ends as failed: that opens the ticket there. A run that is open already stays the one
    if ($script:PimUpdTrack) { try { [void](Open-PimUpdateTrack -Track $script:PimUpdTrack -FromVersion (Get-PimUpdTrackFromVersion) -ToVersion $Version) } catch { } }
    Send-PimUpdaterNotice -Key "$nbRun|$Version|$(if ($Retry) { 'again' } else { 'stays' })" -Title 'PIM Manager does not work, and the version before is not back' `
        -Detail ($nbText + $(if ($Retry) { ' It is tried again by itself.' } else { ' A newer version is installed by itself as soon as there is one.' }))   # UPDATE-COMPLETE-1: never a step for the customer
    return $nbText
}
function Write-PimUpdaterOrderAudit {
    # UPDATE-NOW-AUDIT-1: one audit row per 'update now' / forced update (Add-PimUpdateNowAudit). Returns $true the first time.
    param([AllowNull()][hashtable]$Signal, [Parameter(Mandatory)][string]$Outcome, [string[]]$Switches = @())
    $auCs = $null; try { $auCs = Get-PimUpdaterStoreCsHealed } catch { $auCs = $null }
    if (-not "$auCs".Trim() -or -not (Get-Command Write-PimSqlAuditEvent -ErrorAction SilentlyContinue)) { return $false }
    $au = Add-PimUpdateNowAudit -Signal $Signal -Outcome $Outcome -Switches $Switches -RunningVersion "$($script:PimRunningVersion)" `
              -GetSeen { Get-PimSqlSetting -ConnectionString $auCs -Name 'UpdateNowAudited' } `
              -SetSeen { param($o) Set-PimSqlSetting -ConnectionString $auCs -Name 'UpdateNowAudited' -ValueJson (ConvertTo-Json -InputObject $o -Depth 4 -Compress) } `
              -Write { param($r) Write-PimSqlAuditEvent -ConnectionString $auCs -Actor "$(if ("$selfJob".Trim()) { $selfJob } else { 'updater' })" -ActorSource 'update' -Action "$($r.action)" -Target "version $($r.version)" -After $r -Result "$($r.outcome)" }
    if ("$($au.line)" -and $au.first) { Say "update now: $($au.line)" 'Yellow' }
    return [bool]$au.first
}
function Get-PimUpdateNowRingApproval {
    <# The version THIS ring approves right now, read the way the normal run reads it, without downloading anything:
       @{ version; reason; unread }. '' = nothing approved / not readable (the signal then starts nothing); unread = Invardia gave no
       answer, or an error instead of one. #>
    param([string]$Cs)
    # UPDATE-RETRY-AFTER-1: a check that met a 503 / 429 makes no further Invardia call; RING-AUTHORITY-1: a refused head
    # check pulls nothing. $ring is this execution's EFFECTIVE ring (the ring /head named).
    if ($script:PimInvardiaBusy -or ($script:PimRingAuth -and $script:PimRingAuth.busy)) { return @{ version = ''; reason = 'Invardia asked to wait (503 / 429) in this check -- not asked again until the next check' } }
    if ($script:PimRingAuth -and ($script:PimRingAuth.refused -or $script:PimRingAuth.malformed)) { return @{ version = ''; reason = "$($script:PimRingAuth.line)" } }
    try {
        if ($updSource -eq 'invardia') {
            $lic = ConvertTo-PimInvardiaLicenceText -Value (Get-PimSqlSetting -ConnectionString $Cs -Name 'License')
            $k = Resolve-PimInvardiaInstallKey -GetSetting { param($n) Get-PimSqlSetting -ConnectionString $Cs -Name $n }
            $b = ''; try { $b = "$(Get-PimSqlSetting -ConnectionString $Cs -Name 'LicenceRequestBaseUrl')".Trim() } catch { }
            $ringN = -1; if (-not [int]::TryParse($ring, [ref]$ringN) -or $ringN -lt 0 -or $ringN -gt 3) { return @{ version = ''; reason = "no update ring ('$ring')" } }
            if (-not "$lic".Trim()) { return @{ version = ''; reason = 'no licence in the store' } }
            $seq = Resolve-PimInvardiaAppliedSequence -JobEnv ([Environment]::GetEnvironmentVariables()) -Ring $ring
            if ($seq.source -eq 'unread') { return @{ version = ''; reason = "$($seq.reason)" } }
            # INV-S16: the install's lasting id, READ from the store (the updater never creates one); none = no header
            $iid = ''; if (Get-Command Resolve-PimInvardiaInstallId -ErrorAction SilentlyContinue) { $iid = Resolve-PimInvardiaInstallId -GetSetting { param($n) Get-PimSqlSetting -ConnectionString $Cs -Name $n } }
            $p = Invoke-PimInvardiaManifestPull -Http { param($m, $u, $bd, $h) Invoke-PimLicenceHttp -Method $m -Url $u -Body $bd -Headers $h } `
                     -BaseUrl $b -InstallKey $k -LicenceText $lic -Ring $ringN -InstallId $iid -Retry ([bool]$script:PimInvardiaRetryOn)
            if ($p.busy) { $script:PimInvardiaBusy = $true }
            if ($p.status -eq 204) { return @{ version = ''; reason = 'Invardia has nothing released for this ring' } }
            if ($p.status -ne 200) { return @{ version = ''; unread = $true; reason = "the ring's manifest could not be read ($($p.reason))" } }
            $v = Test-PimInvardiaManifest -Response $p.body -AppliedSequence ([int]$seq.applied) -RunningVersion "$($script:PimRunningVersion)" -Ring $ringN
            if (-not $v.ok) { return @{ version = ''; reason = "the ring's manifest was refused ($($v.reason))" } }
            if ($v.hold) { return @{ version = ''; reason = "the ring's manifest is held ($($v.reason))" } }
            if ([int]$seq.unprovenLegacy -gt 0 -and $v.sequence -lt [int]$seq.unprovenLegacy) { return @{ version = ''; reason = 'the replay watermark needs a decision (see the nightly run)' } }
            return @{ version = "$($v.version)"; reason = "the signed manifest for ring $ringN" }
        }
        if ($updSource -eq 'invardia-community') {
            # COMMUNITY-CLAIM-ON-YES: a Community install with an install key takes Update now like Pro -- the ring's approval
            # is the SIGNED Community manifest (anonymous channel, kind community, its own watermark), read without a download.
            $b = ''; try { $b = "$(Get-PimSqlSetting -ConnectionString $Cs -Name 'LicenceRequestBaseUrl')".Trim() } catch { }
            $seq = Resolve-PimInvardiaAppliedSequence -JobEnv ([Environment]::GetEnvironmentVariables()) -Ring $ring -Kind 'community'
            if ($seq.source -eq 'unread') { return @{ version = ''; reason = "$($seq.reason)" } }
            $ca = Get-PimInvardiaCommunityApproval -BaseUrl $b -Ring $ring -AppliedSequence ([int]$seq.applied) -RunningVersion "$($script:PimRunningVersion)"
            if ($ca.busy) { $script:PimInvardiaBusy = $true }
            return $ca
        }
        # UPDATE-SIGNED-ONLY-1: the unsigned storage-container channel was removed -- only the signed Invardia manifests approve.
        return @{ version = ''; reason = 'this environment has no ring source to approve a version' }
    } catch { return @{ version = ''; unread = $true; reason = "the ring's approval could not be read ($((("$($_.Exception.Message)") -split "`n")[0]))" } }
}
function Get-PimUpdateNowPatchApproval {
    <# IPRC-HEAD-FAST-1: the approval of a quick slot let through by the /head answer's imagePatch -- the manifest pull WITH
       runningVersion (Pro POST /manifest, or the Community channel), then the SAME install-side check the nightly run uses
       (Get-PimUpdateNowPatchDecision: Test-PimInvardiaManifest + Get-PimInvardiaImagePatchChoice + Select-PimInvardiaRingOrPatch).
       Nothing downloaded. @{ ok; version; sequence; line }; ok only for a verified image-only patch of the running version. #>
    param([string]$Cs)
    $pre = "update now: the image-only patch of the running $($script:PimRunningVersion)"
    if ($script:PimInvardiaBusy -or ($script:PimRingAuth -and $script:PimRingAuth.busy)) { return @{ ok = $false; version = ''; sequence = 0; line = "$pre -- Invardia asked to wait (503 / 429) in this check; not started" } }
    if ($script:PimRingAuth -and ($script:PimRingAuth.refused -or $script:PimRingAuth.malformed)) { return @{ ok = $false; version = ''; sequence = 0; line = "$pre -- $($script:PimRingAuth.line)" } }
    try {
        $ringN = -1; if (-not [int]::TryParse($ring, [ref]$ringN) -or $ringN -lt 0 -or $ringN -gt 3) { return @{ ok = $false; version = ''; sequence = 0; line = "$pre -- no update ring ('$ring'); not started" } }
        $b = ''; try { $b = "$(Get-PimSqlSetting -ConnectionString $Cs -Name 'LicenceRequestBaseUrl')".Trim() } catch { }
        $hk = @(@("$($script:PimRunningVersion)", $lastBuilt, "$($env:PIM_UPDATE_LAST_GOOD)", "$($script:PimIuFloor)") | ForEach-Object { ConvertTo-PimUpdateVersion -Value $_ } | Where-Object { $_ } | Sort-Object -Descending)
        $dArgs = @{ RunningVersion = "$($script:PimRunningVersion)"; Ring = $ringN; HighestKnownVersion = $(if ($hk.Count) { "$($hk[0])" } else { '' })
                    AllowMajor = ("$($env:PIM_UPDATE_ALLOW_MAJOR)".Trim() -eq '1') }   # UPDATER-DOWNGRADE-OVERRIDE-1: no setting moves an install back
        if ($updSource -eq 'invardia') {
            $lic = ConvertTo-PimInvardiaLicenceText -Value (Get-PimSqlSetting -ConnectionString $Cs -Name 'License')
            if (-not "$lic".Trim()) { return @{ ok = $false; version = ''; sequence = 0; line = "$pre -- no licence in the store; not started" } }
            $k = Resolve-PimInvardiaInstallKey -GetSetting { param($n) Get-PimSqlSetting -ConnectionString $Cs -Name $n }
            $seq = Resolve-PimInvardiaAppliedSequence -JobEnv ([Environment]::GetEnvironmentVariables()) -Ring $ring
            if ($seq.source -eq 'unread') { return @{ ok = $false; version = ''; sequence = 0; line = "$pre -- $($seq.reason)" } }
            if ([int]$seq.unprovenLegacy -gt 0) { return @{ ok = $false; version = ''; sequence = 0; line = "$pre -- the replay watermark needs a decision (see the nightly run); not started" } }
            $iid = ''; if (Get-Command Resolve-PimInvardiaInstallId -ErrorAction SilentlyContinue) { $iid = Resolve-PimInvardiaInstallId -GetSetting { param($n) Get-PimSqlSetting -ConnectionString $Cs -Name $n } }
            $p = Invoke-PimInvardiaManifestPull -Http { param($m, $u, $bd, $h) Invoke-PimLicenceHttp -Method $m -Url $u -Body $bd -Headers $h } `
                     -BaseUrl $b -InstallKey $k -LicenceText $lic -Ring $ringN -InstallId $iid -Retry ([bool]$script:PimInvardiaRetryOn) -RunningVersion "$($script:PimRunningVersion)"
            if ($p.busy) { $script:PimInvardiaBusy = $true }
            return (Get-PimUpdateNowPatchDecision -Status ([int]$p.status) -Body $p.body -PullReason "$($p.reason)" -AppliedSequence ([int]$seq.applied) -Kind 'code' @dArgs)
        }
        if ($updSource -eq 'invardia-community') {
            $seq = Resolve-PimInvardiaAppliedSequence -JobEnv ([Environment]::GetEnvironmentVariables()) -Ring $ring -Kind 'community'
            if ($seq.source -eq 'unread') { return @{ ok = $false; version = ''; sequence = 0; line = "$pre -- $($seq.reason)" } }
            $p = Invoke-PimInvardiaCommunityPull -BaseUrl $b -Ring $ringN -RunningVersion "$($script:PimRunningVersion)"
            if ($p.busy) { $script:PimInvardiaBusy = $true }
            return (Get-PimUpdateNowPatchDecision -Status ([int]$p.status) -Body $p.body -PullReason "$($p.reason)" -AppliedSequence ([int]$seq.applied) -Kind 'community' @dArgs)
        }
        return @{ ok = $false; version = ''; sequence = 0; line = "$pre -- this environment has no signed Invardia source; not started" }
    } catch { return @{ ok = $false; version = ''; sequence = 0; line = "$pre -- could not be checked ($((("$($_.Exception.Message)") -split "`n")[0])); not started" } }
}
# ---- OPEN-01 (framework "SUPPORT ACCESS" points 1 + 2) -- INVARDIA'S CONSENT CHANNEL, ON EVERY RUN ----------------------
# EVERY execution -- the nightly run, a hand-started one and each 15-minute "update now" check (it exits just below) -- asks
# Invardia for this install's support consent + session, decides (engine/_shared/PIM-SupportConsent.ps1, PURE) and ONLY when
# an action is due starts ONE run of the in-network support SQL job (mode consent, copied from ca-pim-dbinit), waits for it
# and reads the state back. One line; recorded in pim.Settings SupportConsentState for the heartbeat. Doubt changes nothing.
# NEVER the engine. NEVER fails the update: no key / no store / no answer = one line. The SQL that gives or takes a right is
# in the job's script (tools/setup/_PimSupportSqlJob.ps1), run by the database job's identity -- this updater sends only
# the read of the signed state procedure (Test-PimSupportConsent U-tests).
try {
    . (Join-Path $solRoot 'engine\_shared\PIM-SupportConsent.ps1')
    . (Join-Path $solRoot 'engine\_shared\PIM-SupportGroup.ps1')   # the name of the engine's kept reading, its reasons and its switch (SUPPORT-CLOSE-READ-1); this job reads no group
    . (Join-Path $solRoot 'engine\_shared\PIM-LicenceRequest.ps1')   # Invoke-PimLicenceHttp (PIM-InvardiaUpdate uses it)
    . (Join-Path $solRoot 'engine\_shared\PIM-InvardiaUpdate.ps1')   # the install key + the 15 s GET seam
    $scCs = Get-PimUpdaterStoreCsHealed
    $scKey = ''; $scBase = ''; $scSql = $null; $scGet = $null; $scSet = $null; $scRead = $null; $scRep = $null
    if ("$scCs".Trim()) {
        # DATA-PIM-011: the first reader of the key in this run -- a key only this job's environment holds goes into the store first
        $ikCopy = Copy-PimInstallKeyFromEnvironment -ConnectionString $scCs
        if ("$($ikCopy.line)") { Say "settings import: $($ikCopy.line)" $(if ($ikCopy.state -eq 'copied') { 'Cyan' } else { 'Yellow' }) }
        $scKey = Resolve-PimInvardiaInstallKey -GetSetting { param($n) Get-PimSqlSetting -ConnectionString $scCs -Name $n }
        try { $scBase = "$(Get-PimSqlSetting -ConnectionString $scCs -Name 'LicenceRequestBaseUrl')".Trim() } catch { $scBase = '' }
        $scSql = { param($q) Invoke-PimSqlScalar -ConnectionString $scCs -Sql $q }
        $scGet = { Get-PimSqlSetting -ConnectionString $scCs -Name (Get-PimSupportConsentStateSetting) }
        $scSet = { param($o) Set-PimSqlSetting -ConnectionString $scCs -Name (Get-PimSupportConsentStateSetting) -ValueJson (ConvertTo-Json -InputObject $o -Depth 8 -Compress) }
        $scRead = { Get-PimSqlTenantCache -ConnectionString $scCs -Kind (Get-PimSupportGroupKind) }   # what the ENGINE read: the proof of the group part
        $scRep = { Test-PimSupportGroupSendOn -ConnectionString $scCs }
    } else { $scKey = Resolve-PimInvardiaInstallKey -GetSetting $null }
    $scStart = {
        param($Decision, $Answer)
        # the job builder (tools/setup, in the image): loaded only when an action is due
        . (Join-Path $solRoot 'tools\setup\_PimScriptDoc.ps1'); . (Join-Path $solRoot 'tools\setup\_PimSupportSqlAccess.ps1'); . (Join-Path $solRoot 'tools\setup\_PimSupportSqlJob.ps1')
        $scArm = { param($m, $p, $b) if ($null -ne $b) { Invoke-PimArm -Method $m -Path $p -Body $b } else { Invoke-PimArm -Method $m -Path $p } }
        # CONSENT-AFTER-CONVERGE: the database job by the install resolver (ca-pim-dbinit, or caj-pim-dbinit at a new-name
        # install); when it does not exist YET (the converge creates it later in this run) the job starter says 'not ready'.
        $scTpl = 'ca-pim-dbinit'
        try { $scRec = $null; if ("$scCs".Trim()) { $scRec = Get-PimSqlSetting -ConnectionString $scCs -Name 'InstallNames' }; $scTpl = Get-PimDbInitJobName -ManagerApp $managerApp -Record $scRec } catch { $scTpl = 'ca-pim-dbinit' }
        # DBINIT-MEMBERSHIP (framework 4.5 point 5 (c)/(d)): the consent job runs as the database job's identity -- it is started
        # ONLY when that identity's SQL admin group membership is READ BACK now (Graph, read only; the converge of the full run
        # puts it there). Not read back = NOT started, with the reason. No database job yet = the job starter's own 'not ready'.
        $scGraph = { param($m, $p, $b) if ($null -ne $b) { Invoke-PimGraph -Method $m -Path $p -Body $b } else { Invoke-PimGraph -Method $m -Path $p } }
        # 3.0.48 (D): a REFUSED read (not 'not a member') falls back on an earlier proof -- the stored read-back (pim.Settings),
        # else the database job's last successful run (inside the gate). Known absent / never proven = not started.
        $scProof = $null
        if ("$scCs".Trim()) { try { $scProof = Get-PimDbInitStoredProof (Get-PimSqlSetting -ConnectionString $scCs -Name (Get-PimDbInitProofSetting)) } catch { $scProof = $null } }
        $scGate = Invoke-PimDbInitMembershipGate -Arm $scArm -Graph $scGraph -SubscriptionId $sub -ResourceGroup $rg -JobName $scTpl -Proof $scProof
        if (-not $scGate.absent -and -not $scGate.start) { return @{ ok = $false; skipped = $false; reason = ''; status = ''; problems = @("not started: $($scGate.reason)") } }
        # framework 4.5 G3a: within 24 h of a FRESH add (recorded by the converge) the identity's token can keep the old group
        # claims -- a refused sign-in is 'waiting for the token to refresh' (not failed), tried again at most once an hour. A
        # membership that existed before has no record and is never 'waiting'.
        $scAdded = $null; $scLastWait = $null
        if ("$scCs".Trim()) {
            try { $scA = Get-PimSqlSetting -ConnectionString $scCs -Name (Get-PimDbInitAddedSetting); if ($scA -is [string] -and "$scA".Trim().StartsWith('{')) { $scA = "$scA" | ConvertFrom-Json }; if ($scA) { $scAdded = $scA.addedUtc } } catch { $scAdded = $null }
            try { $scW = Get-PimSqlSetting -ConnectionString $scCs -Name (Get-PimDbInitTokenWaitSetting); if ($scW -is [string] -and "$scW".Trim().StartsWith('{')) { $scW = "$scW" | ConvertFrom-Json }; if ($scW) { $scLastWait = $scW.atUtc } } catch { $scLastWait = $null }
        }
        $scTw = Get-PimDbInitTokenWait -AddedUtc $scAdded -LastWaitUtc $scLastWait
        if ($scTw.hold) { return @{ ok = $true; skipped = $true; reason = $scTw.reason; status = ''; problems = @() } }
        # SECAUDIT-1a close path (2026-12-04): -Graph lets a close-admin / remove-user also take back (and read back) a SQL
        # admin group membership of the Support app -- the close leaves NO admin, not only no database role
        # UPDATER-OLD-USER-OWNER-1 (3.1.97): the job's last step needs to know who THIS updater is in the database -- the app id of the
        # token its own database connection carries, never a name found there -- and whether the old updater job is gone. Not
        # readable = nothing is taken away (the step still reports who is in db_owner).
        $scMe = ''; $scOldJob = 'unknown'
        try { if ("$scCs".Trim()) { $scMeConn = New-PimSqlConnection -ConnectionString $scCs; $scMe = Get-PimTokenAppId -Token "$($scMeConn.AccessToken)"; $scMeConn.Dispose() } } catch { $scMe = '' }
        try { $scOldJob = Get-PimSupportConsentOldUpdaterJob -Arm $scArm -SubscriptionId $sub -ResourceGroup $rg -SelfJob $selfJob } catch { $scOldJob = 'unknown' }
        $scJob = Invoke-PimSupportConsentJob -Decision $Decision -Answer $Answer -Arm $scArm -SubscriptionId $sub -ResourceGroup $rg -TemplateJobName $scTpl -Graph $scGraph -UpdaterAppId $scMe -UpdaterOldJob $scOldJob
        if ($scJob -and -not $scJob.ok -and -not $scJob.skipped) {
            $scTw2 = Get-PimDbInitTokenWait -AddedUtc $scAdded -Problems @($scJob.problems)
            if ($scTw2.wait) {
                $scTwNote = ''
                if ("$scCs".Trim()) {
                    try { Set-PimSqlSetting -ConnectionString $scCs -Name (Get-PimDbInitTokenWaitSetting) -ValueJson (ConvertTo-Json -Compress -InputObject ([ordered]@{ atUtc = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture); addedUtc = "$scAdded" })) }
                    catch { $scTwNote = " (the wait could not be recorded: $((("$($_.Exception.Message)") -split "`n")[0]) -- the next run may start the job again)" }
                }
                return @{ ok = $true; skipped = $true; reason = "$($scTw2.reason)$scTwNote"; status = "$($scJob.status)"; problems = @() }
            }
        }
        $scJob
    }
    $scRun = Invoke-PimSupportConsentStep -BaseUrl $scBase -InstallKey $scKey -Sql $scSql -StartJob $scStart -GetLast $scGet -SetLast $scSet -GetReading $scRead -GroupReportOn $scRep `
                 -ReadJob { Get-PimSupportConsentJobThere -Arm { param($m, $p, $b) Invoke-PimArm -Method $m -Path $p } -SubscriptionId $sub -ResourceGroup $rg }
    # merge review 2026-11-04 (Test-PimUpdateNow I4: the 15-minute check is ONE line): a 'nothing' decision is recorded for the
    # heartbeat and NOT printed; only an action taken or a failed one is a line.
    if (-not $scRun.ok -or "$($scRun.action)" -ne 'nothing') { Say $scRun.line $(if (-not $scRun.ok) { 'Yellow' } else { 'Cyan' }) }
} catch { Say "support consent: not checked ($($_.Exception.Message)) -- the update continues" 'Yellow' }

# ---- SUPPORT-SQL-JIT-1 RETIRED (owner 2026-11-17: "but we chg to jit") -- support database access is the SQL-level JIT of the
# support SQL access job (tools/setup/Invoke-PimSupportSqlAccessJob.ps1): the Support app's database user in db_owner until a
# set time, taken back by that job. The updater no longer puts the Support app into the SQL admin GROUP (and since framework
# G5a, 3.1.26, it holds no PIM-for-Groups right to do so -- the step could only refuse); its library is deleted.

function Enter-PimUpdaterSharedImageRoll {
    <#
      Before anything that writes an image: the mid-roll marker on this job, READ BACK -- then, with the shared job held off by it,
      the Manager and the shared job are read AGAIN (minutes may have passed since this run planned) and Get-PimIuRollDecision
      decides on what is true now. No marker, or no second read, at an install that has the shared job = nothing is written
      (failed = $true): two writers would undo each other. -> @{ go; failed; same; keep; reason }
    #>
    param([AllowEmptyString()][string]$TargetVersion = '', [AllowEmptyString()][string]$TargetImage = '', [switch]$ConvergeOnly)
    $o = @{ go = $true; failed = $false; same = $false; keep = ''; reason = ''; known = $true }
    if ($script:PimIuAdopt -and $selfJob) {
        $script:PimIuPhaseSet = $true
        $erSet = $null
        try { $erSet = Set-PimIuUpdaterPhase -SubscriptionId $sub -ResourceGroup $rg -JobName $selfJob -Phase 'rolling' } catch { $erSet = [pscustomobject]@{ ok = $false; detail = "$((("$($_.Exception.Message)") -split "`n")[0])" } }
        Say "shared image update: mid-roll marker $(if ($erSet.ok) { 'set' } else { 'NOT set' }) -- $($erSet.detail)" $(if ($erSet.ok) { 'DarkGray' } else { 'Yellow' })
        try {
            $erRead = { try { Invoke-PimArm -Method GET -ApiVersion $script:PimAcaApi -Path (Get-PimIuResourceId -SubscriptionId $sub -ResourceGroup $rg -Kind job -Name (Get-PimIuDefaultJobName)) } catch { if ("$($_.Exception.Message)" -match '(?i)HTTP 404|NotFound') { $null } else { throw } } }
            $erJob = & $erRead
            # the shared job reads the marker right before each of its writes: one already on its way lands before the second read
            if ($erJob -and (Test-PimIuMidSwap -Job $erJob)) { Start-Sleep -Seconds 30; $erJob = & $erRead }
            if ($erJob) { $script:PimIuJob = $erJob }
            $erApp = Get-PimAcaApp -SubscriptionId $sub -ResourceGroup $rg -Name $managerApp
            $erImg = "$(Get-PimAcaAppImage -App $erApp -ContainerName $container)"
            if (-not $erImg) { throw 'the Manager names no image' }
            $erEv = Get-PimUpdaterCodeEvidence -Image $erImg
            $erCode = Get-PimIuRunningCodeVersion -Tags $erApp.tags -ImageTag "$((Split-PimImageReference -Image $erImg).tag)" -Adopt $true @erEv
            $script:PimIuManagerImage = $erImg; $o.known = [bool](ConvertTo-PimIuCodeVersion -Value $erCode)
            if ($erJob -and -not $erSet.ok) { $o.go = $false; $o.failed = $true; $o.reason = "the mid-roll marker could not be written and read back ($($erSet.detail)) -- nothing is rolled while the shared image-update job may write the same apps and jobs" }
            else { $erD = Get-PimIuRollDecision -ManagerImage $erImg -RunningCode $erCode -TargetVersion $TargetVersion -TargetImage $TargetImage -Job $erJob -ConvergeOnly:$ConvergeOnly -CodeUnread:([bool]$erEv.RecordUnread); $o.go = $erD.go; $o.same = $erD.same; $o.keep = $erD.keep; $o.reason = $erD.reason }
        } catch { $o.go = $false; $o.failed = $true; $o.reason = "what runs now could not be read again ($((("$($_.Exception.Message)") -split "`n")[0])) -- nothing is rolled on what was read earlier" }
    }
    return $o
}

function Invoke-PimUpdaterMarkedWrite {
    <#
      A write OUTSIDE the roll that sends a WHOLE template (-Write): it carries the image that was read, so with the shared
      image-update job swapping in between it would put the old image back. Adoption on: never while another updater run works (asked
      again every 30 s, -Tries times) or the shared job is between its swap and its proof, and behind the mid-roll marker, which
      goes again at once. Not possible = THROWS the reason, nothing written. Adoption off, or inside the roll (its marker stands) =
      the write, as it is.
    #>
    param([Parameter(Mandatory)][scriptblock]$Write, [int]$Tries = 1)
    if (-not $script:PimIuAdopt -or $script:PimIuPhaseSet) { return (& $Write) }
    for ($mwN = 1; ; $mwN++) {
        $mwEx = ConvertTo-PimUpdateNowExecutions -Items (Invoke-PimArm -Method GET -Path "/subscriptions/$sub/resourceGroups/$rg/providers/Microsoft.App/jobs/$selfJob/executions" -ApiVersion $script:PimAcaApi -All)
        if ((Get-PimUpdateNowOtherRunning -Executions $mwEx -OwnExecution "$([Environment]::GetEnvironmentVariable('CONTAINER_APP_JOB_EXECUTION_NAME'))") -ne $true) { break }
        if ($mwN -ge $Tries) { throw 'another updater run works on this install -- the next check does it' }
        Start-Sleep -Seconds 30
    }
    $mwIn = Enter-PimUpdaterSharedImageRoll -ConvergeOnly
    try {
        if (-not $mwIn.go) { throw "$($mwIn.reason) -- the next check does it" }
        return (& $Write)
    } finally {
        if ($script:PimIuPhaseSet) {
            $script:PimIuPhaseSet = $false
            $mwClr = Set-PimIuUpdaterPhase -SubscriptionId $sub -ResourceGroup $rg -JobName $selfJob -Phase 'idle'
            if (-not $mwClr.ok) { Say "shared image update: mid-roll marker not cleared ($($mwClr.detail)) -- the next check clears it" 'Yellow' }
        }
    }
}
function Invoke-PimUpdaterManagerPatch {
    <# The Manager's template outside the roll (24x7 / on demand), read before the marker stood: written only when the image it carries
       is still the one the Manager runs (read again behind the marker, Invoke-PimUpdaterMarkedWrite). #>
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][object]$Body)
    Invoke-PimUpdaterMarkedWrite -Write {
        if ($script:PimIuAdopt -and @(@($Body.properties.template.containers) | ForEach-Object { "$($_.image)" }) -cnotcontains "$($script:PimIuManagerImage)") { throw 'the Manager got another image meanwhile -- the next check does it' }
        Invoke-PimArm -Method PATCH -Path $Path -Body $Body
    }
}
# ---- 2-ao. WEBAPP-ONDEMAND-1 points 2 + 5 / WEBAPP-ALWAYSON-APPLY-1 (owner 2026-11-29 / 2026-12-04) -- 24x7 OR ON DEMAND ------
# The UPDATER applies the choice; the web identity only stores it (pim.Settings 'WebAppAlwaysOn', Settings page). Order: the
# setting, else the app's tag invardia-webapp-alwayson (the install parameter), else the product default = ON DEMAND (min
# replicas 0) -- an existing install that never chose moves to on demand here (point 5, owner 2026-11-29; gated by
# Get-PimWebAppAlwaysOnMoveUnchosen); a chosen 24x7 is kept. Every run, the
# 15-minute check too, so a change in Settings is applied within 15 minutes: ONE PATCH of min replicas (+ the tag when the
# setting / tag decided), read back (engine/_shared/PIM-WebAppAlwaysOn.ps1). The Contributor the updater holds on the PIM
# resource group (PIM-RightsList.ps1) -- no new right. SILENT when nothing changes (the quick check stays ONE line); a
# setting that cannot be read changes nothing (a chosen 24x7 is never lowered on a failed read). Never fails the update.
try {
    if ($app) {
        $aoCs = Get-PimUpdaterStoreCsHealed
        $aoSet = $null; $aoRead = $true
        if ("$aoCs".Trim()) { try { $aoSet = Get-PimSqlSettingRaw -ConnectionString $aoCs -Name (Get-PimWebAppAlwaysOnSettingName) } catch { $aoRead = $false; Say "  web app 24x7 / on demand: the setting could not be read ($((("$($_.Exception.Message)") -split "`n")[0])) -- nothing changed this run" 'Yellow' } }
        if ($aoRead) {
            $aoArm = { param($m, $p, $b) if ($m -eq 'PATCH') { Invoke-PimUpdaterManagerPatch -Path $p -Body $b } elseif ($null -ne $b) { Invoke-PimArm -Method $m -Path $p -Body $b } else { Invoke-PimArm -Method $m -Path $p } }
            $ao = Invoke-PimWebAppAlwaysOnApply -SubscriptionId $sub -ResourceGroup $rg -AppName $managerApp -Arm $aoArm -Setting $aoSet -ApiVersion $script:PimAcaApi
            if ($ao.changed -or -not $ao.ok) {
                Say "web app: $($ao.detail)" $(if (-not $ao.ok) { 'Yellow' } else { 'Cyan' })
                if ("$($ao.note)") { Say "  web app: WARNING: $($ao.note)" 'Yellow' }
            }
            if ($ao.changed -and $ao.app) { $app = $ao.app }   # the fact below records what the app declares NOW
        }
    }
} catch { Say "  web app 24x7 / on demand: not applied ($((("$($_.Exception.Message)") -split "`n")[0])) -- the update is not affected" 'Yellow' }

# ---- 2-ms. WEBAPP-ONDEMAND-1 (PIM's PROOF 2026-12-04, steps E / F / I) -- THE MANAGER'S THREE START STEPS, RUN BY THE UPDATER ---
# A cold start of a web app scaled to zero only serves pages, so the settings seed (E), the policy-template upgrade (F) and the
# web app's identity record for the engine (I) are run HERE, each read back, recorded as pim.Settings 'ManagerStartSteps'
# (engine/_shared/PIM-ManagerStartSteps.ps1). Due once per updater version (and every 6 h); never from an updater older than
# the Manager (the follow-up run on the new updater does it). Silent when not due. Never fails the update.
try {
    $msCs = $(if ($app) { Get-PimUpdaterStoreCsHealed } else { $null })
    if ($app -and "$msCs".Trim()) {
        $msVer = ''; try { $msVer = "$(Get-Content -LiteralPath (Join-Path $solRoot 'VERSION') -Raw -ErrorAction Stop)".Trim() } catch { $msVer = '' }
        $msAct = @(); $msActFile = Join-Path $solRoot 'tools/pim-activator/_PimActivatorBuild.ps1'
        if (Test-Path -LiteralPath $msActFile) { $msAct = @(Get-PimActivatorAppNamesFromSource -Text (Get-Content -LiteralPath $msActFile -Raw)) }
        $msGrp = ''; try { $msGrp = "$(Get-PimInstallName -Role sqlAdminGroup)" } catch { $msGrp = '' }
        $msSeed = $(if ($global:PIM_NamingConventions -is [hashtable]) { $global:PIM_NamingConventions } else { @{} })
        $ms = Invoke-PimManagerStartSteps -App $app -OwnVersion $msVer -RunningVersion "$($script:PimRunningVersion)" -Seed $msSeed `
                  -GetSetting { param($n) Get-PimSqlSetting -ConnectionString $msCs -Name $n } `
                  -SetSetting { param($n, $j) Set-PimSqlSetting -ConnectionString $msCs -Name $n -ValueJson $j } `
                  -SeedSettings { Import-PimSettingsSeed -ConnectionString $msCs -Seed $msSeed } `
                  -PolicyTemplates { Initialize-PimPolicyTemplateStore -ConnectionString $msCs -TemplateDir (Join-Path $solRoot 'templates/policy') -Actor 'system:updater' } `
                  -ReadBreakGlass { @(Get-PimSqlSetting -ConnectionString $msCs -Name 'BreakGlassAccounts') <# DATA-PIM-003: the stored list only; an env list is imported once, step 2-ds #> } `
                  -ReadSqlAdminGroup {
                      $msOwner = Get-PimDbInitAdminGroup -Arm { param($m, $p, $b) Invoke-PimArm -Method $m -Path $p } -ResourceGroupId "/subscriptions/$sub/resourceGroups/$rg" -SqlServer $(if ("$($env:PIM_SqlServer)".Trim()) { "$($env:PIM_SqlServer)".Trim() } else { "$($global:PIM_SqlServer)".Trim() })
                      if ($msOwner.isGroup -ne $false) { $msOwner.groupId }
                  } `
                  -ActivatorAppNames $msAct -SqlAdminGroupName $msGrp
        if ($ms.ran) {
            foreach ($l in @($ms.lines)) { Say "  manager start steps: $l" $(if ("$l" -match 'FAILED|not written') { 'Yellow' } else { 'DarkGray' }) }
            Say ("manager start steps ($($ms.reason)): " + $(if ($ms.ok) { 'done, each read back' } else { 'NOT all done -- the next run tries again' })) $(if ($ms.ok) { 'Cyan' } else { 'Yellow' })
        } elseif (-not $ms.ok) { Say "  manager start steps: $($ms.reason)" 'Yellow' }
    }
} catch { Say "  manager start steps: not run ($((("$($_.Exception.Message)") -split "`n")[0])) -- the update is not affected" 'Yellow' }

# ---- 2-ds. DATA-IN-SQL-1 point 3 (framework, owner 2026-12-22) -- ENVIRONMENT SETTINGS COPIED INTO pim.Setting, KEPT IN STEP ---
# A setting or switch is read from SQL only (DATA-PIM-002 / 003 / 004): an environment value set in production is IGNORED.
# So nothing that an install configured through an environment variable is silently lost, the governed settings (the safety
# knobs and the doors) set in an environment (the Manager app, any job of this install, or this run's own) are copied into
# pim.Setting through pim.usp_SettingSet (the audit row: ChangedBy system:updater, the reason names the variable and its
# source), read back and compared, one line per value. A MIRROR of its own rows, re-synced on every run that goes on, tighter only: a value
# changed there is updated in the copy, and a value no longer set anywhere is cleared (never deleted; the history keeps it)
# -- only when every source was read this run, and never when it would weaken a protection. A row somebody else wrote is
# never touched. DATA-PIM-011: this job's own update settings (hold, window, nightly time and days, update now, three step
# switches; role 'updater' = the job as ARM has it now) are copied too -- a COPY only: every step below keeps reading this job's
# own value, so a hold set or lifted on the job counts at once and a store that cannot be read changes nothing. A copy that
# failed never stops the run; it is reported to Invardia as one warning a day (UPDATE-SETTINGS-COPY-FAILED), tried again at the
# end of the run when it could not be registered now. Job and database differ = the job wins, the audit row has both values.
# Then the one-time imports of the pim.Settings values (DATA-PIM-002) and the break-glass list. Never fails
# the update.
# WHEN: once in every run that GOES ON (the nightly run, a hand-started one, a 15-minute check that decided to update), called
# after the gate below. NOT in a 15-minute check that finds nothing: its contract is one call, one line, no other work. The gate
# needs none of it (the hold, the window and "update now" are read from the job itself). A check that reports to Invardia by
# itself first asks what may be sent (Update-PimUpdaterReportSwitches).
# (The body is not indented: the text checks of this step read it line by line.)
function Get-PimUpdaterNewStoreProbeSql { <# PURE. Which of the two tables of 3.1.107 does this database have, and may THIS user run their procedures? #> return "SELECT CASE WHEN OBJECT_ID(N'pim.Setting') IS NULL THEN 0 ELSE 1 END AS hasSetting, CASE WHEN OBJECT_ID(N'pim.AccessGrant') IS NULL THEN 0 ELSE 1 END AS hasAccess, CASE WHEN ISNULL(HAS_PERMS_BY_NAME(N'pim.usp_SettingSet', N'OBJECT', N'EXECUTE'), 0) = 1 AND ISNULL(HAS_PERMS_BY_NAME(N'pim.usp_AccessGrantSet', N'OBJECT', N'EXECUTE'), 0) = 1 THEN 1 ELSE 0 END AS mayRun;" }
function Initialize-PimUpdaterNewStores {
    <#
      ACCESS-UPGRADE-GAP-1 (3.1.109): an install that comes from a release without pim.Setting and pim.AccessGrant (3.1.106 and older) got
      this release's Manager and engine from the PREVIOUS updater, which could not make them. This updater's first run makes them
      BEFORE anything else, copies Manager access at once (the Manager uses the old access list until then) and only then the settings
      copy runs -- a copy into a table that is not there would drop the install's own stricter limits until a later run. New objects
      only: nothing that exists is changed, so no running job is disturbed (the schema step stays where it is). A database that has
      both = one read, nothing done. Never throws.
      An updater that is not db_owner may not run a procedure it has just made (db_ddladmin gives no EXECUTE), and the rights are
      otherwise brought in line only by the schema step -- which a run that rolls nothing never reaches: so the rights of this release
      are given HERE, through the signed procedure, added only (-NoRevoke: safe beside a running job). Tried again while they lack.
    #>
    try {
        $nsCs = "$(Get-PimUpdaterStoreCsHealed)"
        if (-not $nsCs.Trim()) { return }
        $nsHas = @(Invoke-PimSqlQuery -ConnectionString $nsCs -Sql (Get-PimUpdaterNewStoreProbeSql))[0]
        $nsLack = ("$($nsHas.mayRun)" -eq '0')   # a procedure is missing, or this user may not run it
        # ACCESS-ROLLBACK-1: this one may, but the Manager's or the engine's role lost it when the installation was taken back to an older release
        if ("$($nsHas.mayRun)" -eq '1' -and (Get-Command Test-PimSqlAccessWriteRightsLost -ErrorAction SilentlyContinue)) {
            $nsLack = Test-PimSqlAccessWriteRightsLost -ConnectionString $nsCs -Query { param($c0, $q) @(Invoke-PimSqlQuery -ConnectionString $nsCs -Sql $q) }
        }
        if ("$($nsHas.hasSetting)" -eq '0' -or $nsLack) {
            $nsS = Initialize-PimGovernedSettingStore -ConnectionString $nsCs
            Say "first run of this release: the settings table is $(if ($nsS.ok) { 'made' } else { "NOT made ($($nsS.error))" })" $(if ($nsS.ok) { 'Cyan' } else { 'Yellow' })
        }
        if ("$($nsHas.hasAccess)" -eq '0' -or $nsLack) {
            $nsG = Initialize-PimAccessGrantStore -ConnectionString $nsCs
            Say "first run of this release: the access table is $(if ($nsG.ok) { 'made' } else { 'NOT made' })" $(if ($nsG.ok) { 'Cyan' } else { 'Yellow' })
        }
        $nsGiven = $false
        if ($nsLack -and (Get-Command Invoke-PimSqlAccessConverge -ErrorAction SilentlyContinue)) {
            try {
                # rights for the ROLES only: an empty name map = nobody is put into a role here (the schema step does that)
                $nsA = Invoke-PimSqlAccessConverge -ConnectionString $nsCs -NoRevoke -NameMap ([ordered]@{})
                $nsGiven = [bool]$nsA.applied
                Say "first run of this release: the rights on the new tables are $(if ($nsGiven) { 'given' } else { "not given ($($nsA.reason))" })" $(if ($nsGiven) { 'Cyan' } else { 'DarkGray' })
            } catch { $nsGiven = $true; Say "first run of this release: not every right could be given ($((("$($_.Exception.Message)") -split "`n")[0]))" 'Yellow' }
        }
        if ("$($nsHas.hasAccess)" -eq '0' -or $nsGiven) {
            Say 'first run of this release: Manager access is copied into the access table now' 'Cyan'
            if (Get-Command Invoke-PimUpdaterEsbStep -ErrorAction SilentlyContinue) { Invoke-PimUpdaterEsbStep -When 'first run' }
            [void](Invoke-PimUpdaterAccessGrantStep -When 'first run' -CopyOnly)
        }
    } catch { Say "first run of this release: the new tables were not made now ($((("$($_.Exception.Message)") -split "`n")[0])) -- a later step of this run tries again" 'Yellow' }
}
function Invoke-PimUpdaterSettingsCopy {
$script:PimSettingsCopyWhy = 'the copy did not run'   # '' = copied (or its report is registered)
$dsCs = ''
$dsSwitch = 'they were not copied into the store this run'   # DATA-PIM-011: until the copy below is proven, this run sends no switchable part
try {
    $dsCs = Get-PimUpdaterStoreCsHealed
    if ("$dsCs".Trim() -and (Get-Command Import-PimGovernedSettingsFromEnvironment -ErrorAction SilentlyContinue)) {
        $dsSources = [System.Collections.Generic.List[object]]::new()
        $dsPull = [System.Collections.Generic.List[object]]::new()   # the managed-tenant pull job(s) of this store
        $dsComplete = $true   # every source read: only then may the copy clear a value no environment sets any more
        # role: the value that APPLIED BEFORE wins per setting -- an engine knob takes the engine job's value, a door the Manager
        # app's (Import-PimGovernedSettingsFromEnvironment); two environments that differ are a warning in the step's result
        if ($app) { $dsSources.Add(@{ name = "the app $managerApp"; role = 'manager'; values = (Get-PimEnvironmentValueMap -Resource $app) }) } else { $dsComplete = $false }
        try {
            foreach ($dsJob in @(Invoke-PimArm -Method GET -Path "/subscriptions/$sub/resourceGroups/$rg/providers/Microsoft.App/jobs" -ApiVersion $script:PimAcaApi -All)) {
                if ($dsJob -and (Get-PimGovernedDownlinkSourceRole -Job $dsJob -StoreConnection $dsCs) -eq 'downlink') { $dsPull.Add($dsJob) }
                if ($dsJob -and "$($dsJob.name)") { $dsSources.Add(@{ name = "the job $($dsJob.name)"; role = $(if ("$($dsJob.name)" -ieq "$tickJob") { 'engine' } elseif ("$($dsJob.name)" -ieq "$selfJob") { 'updater' } else { Get-PimGovernedDownlinkSourceRole -Job $dsJob -StoreConnection $dsCs }); pullOfUnknownStore = (Test-PimPullOfUnknownStore -Job $dsJob); values = (Get-PimEnvironmentValueMap -Resource $dsJob) }) }
            }
        } catch { $dsComplete = $false; Say "  settings import: the jobs of this install could not be listed ($((("$($_.Exception.Message)") -split "`n")[0])) -- only the app's values are copied this run, nothing is cleared" 'Yellow' }
        $dsOwn = @{}; foreach ($dsE in @([Environment]::GetEnvironmentVariables('Process').GetEnumerator())) { if ("$($dsE.Key)" -like 'PIM_*' -and "$($dsE.Value)".Trim()) { $dsOwn["$($dsE.Key)"] = "$($dsE.Value)".Trim() } }
        $dsSources.Add(@{ name = 'this update run'; values = $dsOwn })
        $dsSrc = @($dsSources.ToArray())
        $dsG = Import-PimGovernedSettingsFromEnvironment -Sources $dsSrc -ConnectionString $dsCs -SourcesComplete $dsComplete
        $script:PimSettingsCopyWhy = $(if ($dsG.jobCopy -and $dsG.jobCopy.ok) { '' } else { "$($dsG.jobCopy.why)" })
        if (-not $script:PimSettingsCopyWhy -and -not ($dsG.jobCopy -and $dsG.jobCopy.ok)) { $script:PimSettingsCopyWhy = 'the copy gave no result' }
        foreach ($l in @($dsG.lines)) { Say "settings import: $l" $(if ("$l" -match 'NOT|DIFFERS|could not|WARNING') { 'Yellow' } else { 'Cyan' }) }
        # the engine job's switches are in the store (or it has none): only then may this run report anything that can be off
        $dsEng = [bool]@($dsSrc | Where-Object { "$(Get-PimGovernedSourceRole $_)" -eq 'engine' }).Count
        if ($dsG.ok -and $dsEng) { $dsSwitch = '' } elseif (-not $dsEng) { $dsSwitch = 'the engine job was not read this run' }
        # recorded once: from now on a 15-minute check that reports knows the engine job's switches are in the store
        if (-not $dsSwitch) { try { if (-not (Read-PimEnvImportMarker -ConnectionString $dsCs).ContainsKey('UplinkBlocks')) { Add-PimEnvImportMarker -ConnectionString $dsCs -Names @('UplinkBlocks') } } catch { Say "  settings import: that the report switches are copied was not recorded ($((("$($_.Exception.Message)") -split "`n")[0])) -- the next run tries again" 'Yellow' } }
        # a part switched off on this job or the app only: still off there in this version, but not for the engine's reports
        foreach ($dsO in @($dsSrc | Where-Object { "$(Get-PimGovernedSourceRole $_)" -ne 'engine' -and "$($_.name)" -ne 'this update run' })) {
            $dsOff = @(Get-PimUplinkBlocksFromEnvironment -Values $dsO.values | Where-Object { "$_" -like '*=off' })
            $dsMiss = @($dsOff | Where-Object { @(Get-PimUplinkBlocksFromEnvironment -Values (@($dsSrc | Where-Object { "$(Get-PimGovernedSourceRole $_)" -eq 'engine' }) | Select-Object -First 1).values) -notcontains "$_" })
            if ($dsMiss.Count) { Say "settings import: NOTE $($dsO.name) switches off $($dsMiss -join ', ') but the engine job does not -- only the engine's switches are copied; set them on the Settings page (Protection settings) to switch them off everywhere" 'Yellow' }
        }
        # DATA-PIM-011: the managed tenant's own ring, from the pull job's argument -- once, only when it is unambiguous
        $dsR = Copy-PimDownlinkRingToStore -Jobs @($dsPull.ToArray()) -ConnectionString $dsCs
        foreach ($l in @($dsR.lines)) { Say "settings import: $l" $(if ("$l" -cmatch 'NOT|WARNING') { 'Yellow' } else { 'Cyan' }) }
        # DATA-PIM-002: the feature / lifecycle / policy settings whose readers took PIM_<Name> from the engine's environment
        if (Get-Command Import-PimStoreSettingsFromEnvironment -ErrorAction SilentlyContinue) {
            $dsS = Import-PimStoreSettingsFromEnvironment -Sources $dsSrc -ConnectionString $dsCs
            foreach ($l in @($dsS.lines)) { Say "settings import: $l" $(if ("$l" -match 'NOT|could not') { 'Yellow' } else { 'Cyan' }) }
        }
        # the break-glass library is not among the updater's own loads: load it here (functions only) so the import runs
        if (-not (Get-Command Import-PimBreakGlassFromEnvironment -ErrorAction SilentlyContinue)) {
            $dsBgLib = Join-Path $solRoot 'engine\_shared\PIM-BreakGlassAccounts.ps1'
            if (Test-Path -LiteralPath $dsBgLib) { . $dsBgLib }
        }
        if (Get-Command Import-PimBreakGlassFromEnvironment -ErrorAction SilentlyContinue) {
            $dsB = Import-PimBreakGlassFromEnvironment -Sources $dsSrc -ConnectionString $dsCs
            if ("$($dsB.line)") { Say "settings import: $($dsB.line)" $(if ($dsB.ok) { 'Cyan' } else { 'Yellow' }) }
        }
    }
} catch { Say "  settings import: not run ($((("$($_.Exception.Message)") -split "`n")[0])) -- the update is not affected; the next run tries again" 'Yellow' }
$global:PIM_UplinkSwitchCopyFailed = ''   # this copy's own answer replaces what an earlier check of this run knew
if (Get-Command Update-PimUplinkSwitchCache -ErrorAction SilentlyContinue) { [void](Update-PimUplinkSwitchCache -ConnectionString "$dsCs" -CopyFailed "$dsSwitch") }
if ($script:PimSettingsCopyWhy) {
    Say "settings import: WARNING the update job's settings were not copied to the database ($($script:PimSettingsCopyWhy)) -- the update goes on with the job's own values" 'Yellow'
    if (Get-Command Register-PimUpdateJobCopyReport -ErrorAction SilentlyContinue) {
        $dsRep = Register-PimUpdateJobCopyReport -ConnectionString "$dsCs"
        Say "        reported to Invardia as a warning: $($dsRep.reason)" 'DarkGray'
        if ($dsRep.done) { $script:PimSettingsCopyWhy = '' }
    }
}
}
function Start-PimUpdaterTrack {
    <# OPEN-13: the tracker of this run ($script:PimUpdTrack; $null = nothing is reported). It opens no run yet. PIM-InvardiaUpdate.ps1 is loaded by the
       caller (a load in here would end with this function); what its scriptblocks read later stands in the script's scope. #>
    $script:utCs = $null; try { $script:utCs = Get-PimUpdaterStoreCsHealed } catch { $script:utCs = $null }
    $script:utGet = $null; if ("$($script:utCs)".Trim()) { $script:utGet = { param($n) Get-PimSqlSetting -ConnectionString $script:utCs -Name $n } }
    $utKey = Resolve-PimInvardiaInstallKey -GetSetting $script:utGet
    $utBase = ''; if ($script:utGet) { try { $utBase = "$(& $script:utGet 'LicenceRequestBaseUrl')".Trim() } catch { $utBase = '' } }
    # UPDATE-TRACK stage rule + late END (TELEMETRY-LIVE-1219, 3.1.103): an END that was not taken is kept in pim.Settings
    # 'UpdateTrackPendingEnd' and sent at the next start, BEFORE a new run is opened (Submit-PimUpdateTrackLateEnd)
    $utLoadEnd = $null; $utSaveEnd = $null
    if ("$($script:utCs)".Trim()) {
        $utLoadEnd = { Get-PimSqlSetting -ConnectionString $script:utCs -Name $script:PimUpdateTrackPendingEndSetting }
        $utSaveEnd = { param($v) Set-PimSqlSetting -ConnectionString $script:utCs -Name $script:PimUpdateTrackPendingEndSetting -ValueJson $(if ($null -eq $v) { '{}' } else { $v | ConvertTo-Json -Depth 4 -Compress }) }
    }
    $script:PimUpdTrack = New-PimUpdateTrack -Enabled (Test-PimUpdateTrackOn -Value "$($env:PIM_UPDATE_TRACK)") -InstallKey $utKey -BaseUrl $utBase -Ring $ring -Log { param($l) Say $l 'DarkGray' } -LoadEnd $utLoadEnd -SaveEnd $utSaveEnd
    if ($script:PimUpdTrack.enabled) { [void](Submit-PimUpdateTrackLateEnd -Track $script:PimUpdTrack); Set-PimUpdTrackStage -Stage 'check' }
    else { Say "update track: not reported -- $($script:PimUpdTrack.why)" 'DarkGray'; $script:PimUpdTrack = $null }
}
function Update-PimUpdaterReportSwitches {
    <#
      DATA-PIM-011: what may a 15-minute check send that reports to Invardia BEFORE (or without) the settings copy of this run? The
      stored switches are read; until a run has recorded that the engine job's own switches are in the store ('EnvImportDone'), or
      when that cannot be read, no part that can be switched off is sent. Silent, never throws.
    #>
    param([AllowEmptyString()][string]$Cs = '')
    if (-not (Get-Command Update-PimUplinkSwitchCache -ErrorAction SilentlyContinue)) { return }
    $rsWhy = ''
    try { if (-not (Read-PimEnvImportMarker -ConnectionString $Cs).ContainsKey('UplinkBlocks')) { $rsWhy = 'they were not copied into the store yet' } }
    catch { $rsWhy = 'whether they were copied into the store could not be read' }
    [void](Update-PimUplinkSwitchCache -ConnectionString "$Cs" -CopyFailed $rsWhy)
}

# ---- 2-sj. SECAUDIT-1a 4c (framework) / WEBAPP-ONDEMAND-1 point 3 -- THE UPDATER SWEEPS ENDED SUPPORT GRANTS, EVERY RUN ------
# An independent sweeper beside the grant job (at the grant's end) and the hourly uplink job (every run): the web app no
# longer sweeps (it sleeps when on demand), so this run -- the 15-minute check too -- closes every time-limited support grant
# past its end through the SIGNED procedure [pimsupport].[usp_SupportRevoke] @Mode = 'expired'. The updater's OWN database
# user executes it with EXECUTE on that one procedure (granted to pim_updater by the support SQL, 3.1.97); no right is added.
# Silent when nothing ended; a problem is reported ONCE (engine/_shared/PIM-UpdaterSupportSweep.ps1). Never fails the update.
try {
    $sjCs = $(if (Get-Command Invoke-PimUpdaterSupportSweep -ErrorAction SilentlyContinue) { Get-PimUpdaterStoreCsHealed } else { '' })   # loaded at the top; absent only in a test harness
    if ("$sjCs".Trim()) {
        $sjRes = Invoke-PimUpdaterSupportSweep -Sql { param($q) Invoke-PimSqlScalar -ConnectionString $sjCs -Sql $q } `
                    -Audit { param($a) Write-PimSqlAuditEvent -ConnectionString $sjCs -Actor $selfJob -ActorSource 'update' -Action "$($a.action)" -Target "$($a.target)" -After $a -Result "$($a.result)" } `
                    -GetSetting { param($n) Get-PimSqlSettingRaw -ConnectionString $sjCs -Name $n } `
                    -SetSetting { param($n, $j) Set-PimSqlSetting -ConnectionString $sjCs -Name $n -ValueJson $j } `
                    -Say { param($t, $c) Say $t $c }
    }
} catch { Say "  support access: the updater's sweep did not run ($((("$($_.Exception.Message)") -split "`n")[0])) -- the update is not affected" 'Yellow' }
# R8-06: a support access that was given or taken away without a row in the audit list gets its row now. No new right.
try {
    if ("$sjCs".Trim()) {
        [void](Invoke-PimUpdaterSupportAccessRecord -Sql { param($q) Invoke-PimSqlScalar -ConnectionString $sjCs -Sql $q } `
                    -Audit { param($a) Write-PimSqlAuditEvent -ConnectionString $sjCs -Actor $selfJob -ActorSource 'update' -Action "$($a.action)" -Target "$($a.target)" -After $a -Result "$($a.result)" } `
                    -GetSetting { param($n) Get-PimSqlSettingRaw -ConnectionString $sjCs -Name $n } `
                    -SetSetting { param($n, $j) Set-PimSqlSetting -ConnectionString $sjCs -Name $n -ValueJson $j } `
                    -Say { param($t, $c) Say $t $c })
    }
} catch { Say "  support access: it was not compared with the audit list ($((("$($_.Exception.Message)") -split "`n")[0])) -- the update is not affected" 'Yellow' }

# ---- 2-ct. CUSTOMER-TRUST-LAYER-1 (owner 2026-12-09) -- REPORTING ONLY ---------------------------------------------------------
# Is the customer CA layer set (the install vault's secret 'customer-trust-ca', read by ARM), which certificates (subject, SHA-256
# thumbprint, expiry) and is it mounted on every PIM app / job -> pim.Settings 'CustomerTrustState' (Invardia's shared helper
# Get-CustomerTrustHeartbeat; NEVER the PEM), written when it changed or is 6 h old. The heartbeat (TrustLayer), the Manager's
# read-only card and the 'trust-check' expiry warnings read it. The PEM: this job's OWN vault read (its one-secret read right);
# used in memory only. Fix round 1 (both reviews + Invardia): a failed / denied read NEVER changes the layer anywhere -- the fact
# is recorded as UNREADABLE with the reason; the layer comes off only when ARM says the secret is ABSENT. Never fails the update.
try {
    $ctCs = $(if (Get-Command Save-PimCustomerTrustFact -ErrorAction SilentlyContinue) { Get-PimUpdaterStoreCsHealed } else { '' })   # loaded at the top; absent only in a test harness
    if ("$sub".Trim() -and "$rg".Trim() -and "$ctCs".Trim()) {
        $ctArm = { param($m, $p, $b) if ($null -ne $b) { Invoke-PimArm -Method $m -Path $p -Body $b } else { Invoke-PimArm -Method $m -Path $p } }
        $ctInst = Read-PimCtInstall -Arm $ctArm -SubscriptionId $sub -ResourceGroup $rg
        # VAULT-CHOICE-BY-MARKS-1: the name first; else the ONE vault with PIM's marks (never one the layer is not read from)
        $ctVault = Get-PimCtVaultChoice -Vaults @($ctInst.vaults) -VaultName "$($env:PIM_KeyVaultName)".Trim() -ByMarks -LayerHosts @(Get-PimCtLayerHosts -Resources (@($ctInst.apps) + @($ctInst.jobs)))
        if ($ctVault.ok) {
            # the ARM read of the secret: ONLY "the secret itself is not there" is absent; any other error (a wrong subscription, a
            # missing resource group, no right) = NOT absent -- nothing is stripped, the fact is recorded UNREADABLE with the reason
            $ctExistErr = ''
            $ctPres = Get-PimCtSecretPresence -Arm $ctArm -VaultId $ctVault.id; $ctSet = $ctPres.exists; $ctExistErr = $ctPres.error
            $script:PimCtVaultUri = "$($ctVault.uri)".TrimEnd('/')
            # the vault bundle through the Key Vault API only (never the mounted file: that is the value this run may refresh)
            $script:PimCtPem = ''; $ctErr = $ctExistErr
            if ($ctSet -and -not $ctErr) {
                try { $script:PimCtPem = "$((Invoke-PimRest -Method GET -Url "$($script:PimCtVaultUri)/secrets/$(Get-PimCustomerTrustSecretName)?api-version=7.4" -Resource 'https://vault.azure.net' -MaxRetry 1).value)" }
                catch { $script:PimCtPem = ''; $ctErr = (("$($_.Exception.Message)" -split "`n")[0]).Trim() }
                if (-not $script:PimCtPem.Trim() -and -not $ctErr) { $ctErr = 'the vault returned no value' }
            }
            # the VALUE route (the Manager, the request app, this updater job): kept / refreshed from the vault bundle (a renewed
            # certificate = a new value on all of them), taken off only when the secret is ABSENT; written only on a change. Fix round 2:
            # the secret ABSENT while a PIM app / job still references it (deleted outside setup) = the layer comes off EVERY such app /
            # job (the Key Vault-route jobs would not start), recorded as "deleted outside setup" with its own warning
            $ctSync = Sync-PimCustomerTrustValueRoute -Arm $ctArm -Install $ctInst -SecretExists $ctSet -Pem $script:PimCtPem -VaultName $ctVault.name -VaultId $ctVault.id -ReadError $ctErr
            foreach ($l in @($ctSync.lines)) { Say "  $l" $(if ($l -match 'NOT|not checked') { 'Yellow' } else { 'DarkGray' }) }
            if (@($ctSync.lines).Count) { $ctInst = Read-PimCtInstall -Arm $ctArm -SubscriptionId $sub -ResourceGroup $rg }
            $ctRes = @(@($ctInst.apps) + @($ctInst.jobs) | Where-Object { $_ -and (Get-PimCtResourceIdentity -Resource $_).role })
            $ctOut = Save-PimCustomerTrustFact -SecretExists $ctSet -ReadPem { $script:PimCtPem } -Resources $ctRes -ValueMounted @($ctSync.mounted) -ReadError $ctErr -RemovedOutside @($ctSync.removedOutside) -RemovalMarker "$($ctVault.removedMarker)" `
                         -GetSetting { param($n) Get-PimSqlSettingRaw -ConnectionString $ctCs -Name $n } -SetSetting { param($n, $j) Set-PimSqlSetting -ConnectionString $ctCs -Name $n -ValueJson $j } `
                         -Audit { param($a) Write-PimSqlAuditEvent -ConnectionString $ctCs -Actor "$(if ("$selfJob".Trim()) { $selfJob } else { 'updater' })" -ActorSource 'update' -Action "$($a.action)" -Target "$($a.target)" -After $a.after -Result "$($a.result)" }   # CUSTOMER-TRUST-LAYER-1 v7 point 4: accepted-weak root
            $script:PimCtPem = $null
            if ($ctOut.written -or "$($ctOut.reason)" -match '^not recorded') { Say "  customer CA layer: $($ctOut.reason)" $(if ("$($ctOut.reason)" -match 'UNREADABLE|DELETED OUTSIDE|NOT audited') { 'Yellow' } else { 'DarkGray' }) }
        } elseif ($ctVault.missing) {
            # CUSTOMER-TRUST-LAYER-1 point 15: the vault itself is not there. Where an app / job carries the layer, that is "cannot be read" --
            # kept unchanged and recorded as such, never "no customer certificate". Nothing carries it = nothing to say
            $ctRes = @(@($ctInst.apps) + @($ctInst.jobs) | Where-Object { $_ -and (Get-PimCtResourceIdentity -Resource $_).role })
            if (@($ctRes | Where-Object { Test-PimCtLayerPresent -Resource $_ }).Count) {
                Say "  customer CA layer: $($ctVault.reason) -- the layer is kept unchanged" 'Yellow'
                $ctOut = Save-PimCustomerTrustFact -SecretExists $true -ReadPem { '' } -Resources $ctRes -ReadError 'the key vault that holds it was not found' `
                             -GetSetting { param($n) Get-PimSqlSettingRaw -ConnectionString $ctCs -Name $n } -SetSetting { param($n, $j) Set-PimSqlSetting -ConnectionString $ctCs -Name $n -ValueJson $j }
                if ($ctOut.written -or "$($ctOut.reason)" -match '^not recorded') { Say "  customer CA layer: $($ctOut.reason)" 'Yellow' }
            }
        }   # more than one vault and no name: nothing recorded (the setup script names the vault)
    }
} catch { Say "  customer CA layer: not recorded ($((("$($_.Exception.Message)") -split "`n")[0])) -- the update is not affected" 'DarkGray' }   # never silent (Test-PimCodeAudit SWALLOWED-MUTATION)

# ---- 2-wi. WEBAPP-IDLE-PROOF-1 (framework WEBAPP-ONDEMAND-1 v3 point 9 / HEARTBEAT-FIELDS v9) -- THE DAILY IDLE READING ---------
# Once a day (not within 24 h after the install or a change of 24x7 / on demand) ONE ARM read of the Manager's metric Replicas
# (PT1H, Minimum, the 24 h before the read): the hours whose minimum was 0 -> pim.Settings 'WebAppIdleFact'; the heartbeat sends
# it as Sizing.webAppIdleHours24h while it is under 26 h old (engine/_shared/PIM-WebAppSizing.ps1). Every run records a change of
# what the app runs ($app: read back after step 2-ao). The Contributor the updater holds on the PIM resource group covers the
# metrics read -- NO new right; a refused read (403) is recorded as failed (no field, never a 0) and said. Never fails the update.
try {
    $wiCs = $(if ($app) { Get-PimUpdaterStoreCsHealed } else { $null })
    if ($app -and "$wiCs".Trim()) {
        $wiRes = Invoke-PimWebAppIdleRead -App $app -ReadMetrics { param($p) Invoke-PimArm -Method GET -Path $p } `
                     -GetSetting { param($n) Get-PimSqlSetting -ConnectionString $wiCs -Name $n } `
                     -SetSetting { param($n, $j) Set-PimSqlSetting -ConnectionString $wiCs -Name $n -ValueJson $j }
        if ($wiRes.ran -and -not $wiRes.ok) { Say "  web app idle reading: $($wiRes.reason) -- no idle hours are reported until a read succeeds; the update is not affected" 'DarkGray' }
        elseif (-not $wiRes.ran -and "$($wiRes.reason)" -match '^not recorded') { Say "  web app idle reading: $($wiRes.reason) -- the update is not affected" 'DarkGray' }
    }
} catch { Say "  web app idle reading: not recorded ($((("$($_.Exception.Message)") -split "`n")[0])) -- the update is not affected" 'DarkGray' }   # never silent (Test-PimCodeAudit SWALLOWED-MUTATION)

# ---- WEBAPP-ONDEMAND-1 point 4 (owner 2026-12-04 via Invardia: "make sure all solutions report it daily") -- REPORTING ONLY --
# The Manager app as THIS run already read it ($app above: no extra ARM call) -> pim.Settings 'WebAppSizingFact' { readUtc; name;
# minReplicas; maxReplicas; cpu; memoryGi; alwaysOnTag }, written when it changed or is 6 h old; the heartbeat sends it as Sizing
# (engine/_shared/PIM-WebAppSizing.ps1). Every run, the 15-minute check too -- SILENT there (it stays ONE line); never fails the update.
try {
    $wsCs = $(if ($app) { Get-PimUpdaterStoreCsHealed } else { $null })
    if ($app -and "$wsCs".Trim()) {
        $wsRes = Save-PimWebAppSizingFact -App $app -Name $managerApp -GetSetting { param($n) Get-PimSqlSetting -ConnectionString $wsCs -Name $n } `
                     -SetSetting { param($n, $j) Set-PimSqlSetting -ConnectionString $wsCs -Name $n -ValueJson $j }
        if (-not $wsRes.written -and "$($wsRes.reason)" -match '^not recorded') { Say "  web app sizing: $($wsRes.reason) -- the update is not affected" 'DarkGray' }
    }
} catch { Say "  web app sizing: not recorded ($((("$($_.Exception.Message)") -split "`n")[0])) -- the update is not affected" 'DarkGray' }   # never silent (Test-PimCodeAudit SWALLOWED-MUTATION)

$script:PimUpdateNowSignal = $null
$script:PimUpdateNowPatchOnly = $null   # IPRC-HEAD-FAST-1: a quick slot that rolls ONLY the verified image patch of the running code
$script:PimUpdateHeldStep = $false   # UPDATE-TRACK: this run does the running version's own database step again, which a running job held up
$script:PimUpdateRollRetry = $null   # ROLL-RETRY-1: the retry decision when THIS quick run retries a roll the quiesce held
$unEnabled = Test-PimUpdateNowEnabled -Ring $ring -Value "$($env:PIM_UPDATE_NOW)"
$unNightly = "$($env:PIM_UPDATE_NIGHTLY_UTC)".Trim()
# 3.1.72 review N2/C2 (2026-11-27): never widen the CODE cadence. An install whose own nightly cron runs on certain days
# (PIM_UPDATE_NIGHTLY_DAYS, e.g. weekly '* * 0') gets the quarter-hour slots for the SECURITY check only: every quick slot is
# security-only there (as UPDATE NOW off), and its nightly time on any other day is a quick slot (Get-PimUpdaterRunKind).
# Unreadable days = security-only too (fail safe).
$unNightlyDays = "$($env:PIM_UPDATE_NIGHTLY_DAYS)".Trim()
if (-not (ConvertFrom-PimUpdateNowDays -Text $unNightlyDays).every) { $unEnabled = $false }
# D3 (3.1.73): an unreadable day pattern is said in the 15-minute check's ONE line too (Get-PimUpdateNowCodeDaysFact)
$unDaysFact = Get-PimUpdateNowCodeDaysFact -Days $unNightlyDays
$unOwnExec = "$([Environment]::GetEnvironmentVariable('CONTAINER_APP_JOB_EXECUTION_NAME'))".Trim()
$unExecs = $null
$unKind = @{ kind = 'legacy'; reason = 'the updater runs on its nightly cron (no PIM_UPDATE_NIGHTLY_UTC) -- a full run, as before' }
# SEC-PATCH-PIPELINE-1 pt 9 (Invardia 2026-11-27; SEC-LANE-1 G5 / IMAGE-30MIN-1): the quarter-hour slot is a quick check
# WHATEVER PIM_UPDATE_NOW says -- security is not something an operator opts out of. Off = the quick check is security only
# (Invoke-PimUpdateNowQuickCheck -Enabled $false): an image-only release of the running build is applied at once, a code
# release waits for the nightly window. (Was: `if ($unNightly -and $unEnabled)` -- off = every execution a full run.)
if ($unNightly) {
    # ONE ARM read: the job's executions -- this execution's start time, whether the slot
    # already had its scheduled execution, and whether another execution is running.
    try { $unExecs = ConvertTo-PimUpdateNowExecutions -Items (Invoke-PimArm -Method GET -Path "/subscriptions/$sub/resourceGroups/$rg/providers/Microsoft.App/jobs/$selfJob/executions" -ApiVersion $script:PimAcaApi -All) } catch { $unExecs = $null }
    $unStart = $script:PimUpdateStartedUtc; $unTol = 180
    if ($null -ne $unExecs -and $unOwnExec) {
        $unMine = @($unExecs | Where-Object { "$($_.name)" -eq $unOwnExec }) | Select-Object -First 1
        if ($unMine -and $null -ne $unMine.startUtc) { $unStart = $unMine.startUtc; $unTol = 120 }
    }
    $unKind = Get-PimUpdaterRunKind -NightlyUtc $unNightly -StartUtc $unStart -Executions $unExecs -OwnExecution $unOwnExec -ToleranceSeconds $unTol -Enabled $unEnabled -NightlyDays $unNightlyDays
}

# ---- UPDATE-RETRY-AFTER-1 (framework, Invardia 2026-12-04) -- WHICH CALLS OF THIS EXECUTION WAIT AND ASK AGAIN ----------------
# The nightly full run (and a legacy full run) waits on a 503 / 429 (Retry-After, <= 120 s, 3 attempts): a miss costs a night.
# The 15-minute quick check's calls and a "Run now" started by a person are ONE call each (the answer is final).
# NOTE: Get-PimUpdaterRunKind's 'manual' is ANY execution off the schedule -- a person's "Run now" AND a machine-started one
# (the Manager's Run now / wake, an ops start). They all make ONE call per Invardia request and leave the waits to the nightly
# run; a quick slot that a signal turns into an update (UPDATE-NOW) keeps the quick slot's one-call rule too.
$script:PimInvardiaRetryOn = ("$($unKind.kind)" -in @('nightly', 'legacy'))

# ---- RING-AUTHORITY-1 (framework; owner 2026-11-30 "Invardia's record (Recommended)") -- THIS RUN'S EFFECTIVE RING -------------
# A PRO install (PIM_UPDATE_SOURCE=invardia) asks POST /head WITHOUT a ring, ONCE per execution: Invardia answers for its RECORDED
# ring and names it; that ring is the ring of everything below (the manifest pull, its replay watermark, the update track, the
# run record and so the heartbeat's Ring) -- PIM_UPDATE_RING only on the fallbacks (Invardia not reached, 409 noRingOnRecord,
# 422 from an older Invardia). A 401 / 403 / 404 is a refusal and a 200 without a usable ring is malformed: nothing is pulled
# (the full run stops below; the ring's approval reader answers nothing). The quick check uses THIS
# answer as its /head answer (no second call). The anonymous Community channel keeps its own ring (point 1: out of scope).
# Recorded as UpdateState.updateRingSource -> heartbeat Update.ringSource ('record' | 'own').
$script:PimOwnRing = $ring
$script:PimRingAuth = $null
$script:PimRingSource = ''
$script:PimInvardiaBusy = $false   # UPDATE-RETRY-AFTER-1: this execution met a 503 / 429 -> no further Invardia update call
if ($updSource -eq 'invardia') {
    try {
        if (-not (Get-Command Resolve-PimInvardiaRingAuthority -ErrorAction SilentlyContinue)) {
            . (Join-Path $solRoot 'engine\_shared\PIM-LicenceRequest.ps1')
            . (Join-Path $solRoot 'engine\_shared\PIM-InvardiaUpdate.ps1')
        }
        $raCs = Get-PimUpdaterStoreCsHealed
        $raGet = $(if ("$raCs".Trim()) { { param($n) Get-PimSqlSetting -ConnectionString $raCs -Name $n } } else { $null })
        $raKey = Resolve-PimInvardiaInstallKey -GetSetting $raGet
        $raLic = ''; $raIid = ''; $raBase = ''; $raLicErr = ''; $raOff = Test-PimUpdaterTellsUpdatesOff
        if ($raGet) {
            # REVIEW-3182-MINORS A1 (RING-AUTHORITY-1 4(c), 3.1.88): a FAILED read is not "no licence" -- it is handed to the ring
            # check, which then changes nothing this run (no own-ring pull)
            try { $raLic = ConvertTo-PimInvardiaLicenceText -Value (& $raGet 'License') } catch { $raLic = ''; $raLicErr = "$($_.Exception.Message)"; if (-not $raLicErr.Trim()) { $raLicErr = 'the store read failed' } }
            if (Get-Command Resolve-PimInvardiaInstallId -ErrorAction SilentlyContinue) { try { $raIid = Resolve-PimInvardiaInstallId -GetSetting $raGet } catch { $raIid = '' } }
            try { $raBase = "$(& $raGet 'LicenceRequestBaseUrl')".Trim() } catch { $raBase = '' }
        }
        # IMAGE-PATCH-FOR-RUNNING-CODE-1: the head call names the code version this install RUNS (its Manager image's tag; not a
        # release version = left out) -- Invardia's first ask starts making the image-only patch of exactly that version
        $script:PimRingAuth = Resolve-PimInvardiaRingAuthority -BaseUrl $raBase -InstallKey $raKey -LicenceText $raLic -InstallId $raIid -OwnRing $script:PimOwnRing -Retry $script:PimInvardiaRetryOn -RunningVersion "$($script:PimRunningVersion)" -LicenceReadError $raLicErr -FeatureUpdatesOff $raOff
        $script:PimRingSource = "$($script:PimRingAuth.ringSource)"
        $script:PimInvardiaBusy = [bool]$script:PimRingAuth.busy
        if ("$($script:PimRingAuth.ring)" -and "$($script:PimRingAuth.ring)" -ne $ring) {
            $ring = "$($script:PimRingAuth.ring)"
            # UPDATE NOW's default follows the ring (Test-PimUpdateNowEnabled), so it is read again for the effective ring
            $unEnabled = Test-PimUpdateNowEnabled -Ring $ring -Value "$($env:PIM_UPDATE_NOW)"
            if (-not (ConvertFrom-PimUpdateNowDays -Text $unNightlyDays).every) { $unEnabled = $false }
        }
        # the 15-minute check stays ONE line: the ring line is said only on a full run (the quick line names the ring)
        if ($unKind.kind -ne 'quick') { Say $script:PimRingAuth.line $(if ($script:PimRingAuth.refused -or $script:PimRingAuth.malformed -or $script:PimRingAuth.busy) { 'Yellow' } else { 'DarkGray' }) }
    } catch {
        $script:PimRingAuth = $null; $script:PimRingSource = 'own'
        if ($unKind.kind -ne 'quick') { Say "update ring: not asked ($((("$($_.Exception.Message)") -split "`n")[0])) -- this run uses its own ring $ring" 'Yellow' }
    }
}

# ---- 2-iu. SHARED-IMAGE-JOB-ADOPT-1 -- INVARDIA'S SHARED IMAGE-UPDATE JOB AT THIS INSTALL (only with the adoption on) -----------
# Every run, the 15-minute check too, and again after a roll (2e-iu): the tags on every resource, the job caj-pim-image-patch made /
# put right / re-pointed at the image the Manager runs (engine/_shared/PIM-SharedImageJob.ps1 has the rules), a mid-roll marker a
# crashed run left on this job cleared -- only when no other updater execution runs and every code version tag is right -- and
# the job's heartbeat fields stored when its state changed (at most hourly otherwise). A 15-minute check says nothing when there
# is nothing to say. Never fails, delays or changes the update.
function Invoke-PimUpdaterSharedImageStep {
    param([string]$When = 'this run', [switch]$Quiet, [switch]$AfterRoll)
    if ($script:PimIuAdopt) {
        $script:PimIuState = 'error'; $script:PimIuHeld = ''   # until the converge below has answered
        try {
            $iuExecs = $unExecs   # an install still on its nightly-only cron has not read them above
            if (-not $AfterRoll -and $null -eq $iuExecs) { try { $iuExecs = ConvertTo-PimUpdateNowExecutions -Items (Invoke-PimArm -Method GET -Path "/subscriptions/$sub/resourceGroups/$rg/providers/Microsoft.App/jobs/$selfJob/executions" -ApiVersion $script:PimAcaApi) } catch { $iuExecs = $null } }
            $iuOther = $(if ($AfterRoll) { $false } else { Get-PimUpdateNowOtherRunning -Executions $iuExecs -OwnExecution $unOwnExec })
            if ($iuOther -eq $true) { if (-not $Quiet) { Say 'shared image update: another updater execution runs -- it does this' 'DarkGray' }; return }
            if (-not (Get-Command Resolve-PimInvardiaInstallKey -ErrorAction SilentlyContinue)) {
                . (Join-Path $solRoot 'engine\_shared\PIM-LicenceRequest.ps1')
                . (Join-Path $solRoot 'engine\_shared\PIM-InvardiaUpdate.ps1')
            }
            # the key: a store that cannot be read is 'unknown' (nothing is made or removed on it), never 'none'
            $iuCs = "$(Get-PimUpdaterStoreCsHealed)".Trim(); $iuKey = ''; $iuKs = 'unknown'
            if ($iuCs) {
                try {
                    $iuRaw = Get-PimSqlSettingRaw -ConnectionString $iuCs -Name 'InvardiaInstallKey'
                    if ("$iuRaw".Trim()) { try { $iuRaw = "$iuRaw" | ConvertFrom-Json } catch { $iuRaw = "$iuRaw" } }
                    # UNREAD-IS-NOT-NONE-1: the key is the one this read gave, and any setting beside it that cannot be read = unknown
                    $iuBad = @{ why = '' }
                    $iuKey = "$(Resolve-PimInvardiaInstallKey -GetSetting { param($n) if ($n -eq 'InvardiaInstallKey') { $iuRaw } else { try { Get-PimSqlSetting -ConnectionString $iuCs -Name $n } catch { $iuBad.why = "$n was not read"; throw } } })".Trim()
                    if ($iuBad.why) { throw $iuBad.why }
                    $iuKs = $(if ($iuKey) { 'present' } else { 'none' })
                } catch { $iuKey = ''; $iuKs = 'unknown' }
            }
            $iuApp = Get-PimAcaApp -SubscriptionId $sub -ResourceGroup $rg -Name $managerApp
            $iuImg = "$(Get-PimAcaAppImage -App $iuApp -ContainerName $container)"
            $iuRef = Split-PimImageReference -Image $iuImg
            $iuEv2 = Get-PimUpdaterCodeEvidence -Image $iuImg
            $iuPf = Get-PimIuCodeProof -Tags $iuApp.tags -ImageTag "$($iuRef.tag)" @iuEv2
            $iuCode = "$($iuPf.version)"
            # the recorded release: written only from a proof that is not the record itself
            $iuC3 = ConvertTo-PimIuCodeVersion -Value $iuCode
            if ($iuCs -and $iuC3 -and $iuPf.source -in @('image', 'updater')) {
                $iuRr = ''; try { $iuRr = "$((Get-PimSqlSettingRaw -ConnectionString $iuCs -Name 'RunningRelease' | ConvertFrom-Json).version)" } catch { $iuRr = '' }
                if ($iuRr -cne $iuC3) { try { Set-PimSqlSetting -ConnectionString $iuCs -Name 'RunningRelease' -ValueJson (ConvertTo-Json -InputObject ([ordered]@{ version = $iuC3; provenBy = "$($iuPf.source)"; atUtc = [datetime]::UtcNow.ToString('o') }) -Compress) } catch { Say "shared image update: the running release was not recorded ($((("$($_.Exception.Message)") -split "`n")[0]))" 'Yellow' } }
                $script:PimIuRecord = $iuC3
            }
            $iuKv = { param($m, $u, $b) if ($null -ne $b) { Invoke-PimRest -Method $m -Url $u -Body $b -Resource 'https://vault.azure.net' -MaxRetry 2 } else { Invoke-PimRest -Method $m -Url $u -Resource 'https://vault.azure.net' -MaxRetry 2 } }
            # IMAGE-STATUS-15MIN-1 point 5 (Invardia ruling 2026-12-19): the job asks the customer's report switch itself, at every run
            # (image-report-hook.ps1), so an "off" holds also while this updater is stopped. It only needs to know the store.
            $iuSrv = ''; $iuDb = ''
            if ($iuCs -match '(?i)(?:^|;)\s*(?:Server|Data Source)\s*=\s*(?:tcp:)?([^,;]+)') { $iuSrv = $Matches[1].Trim() }
            if ($iuCs -match '(?i)(?:^|;)\s*(?:Database|Initial Catalog)\s*=\s*([^;]+)') { $iuDb = $Matches[1].Trim() }
            $script:PimIuOld = $null
            $iuSt = $null
            if ($iuCs) { try { $iuSt = Read-PimUpdateState -ConnectionString $iuCs; $script:PimIuOld = Get-PimUpdateStateField -Object $iuSt -Key 'imageUpdate' } catch { $script:PimIuOld = $null; $iuSt = $null } }
            $iuRes = Invoke-PimIuConverge -Record $script:PimIuOld -CodeUnread:([bool]$iuPf.unread) -SubscriptionId $sub -ResourceGroup $rg -UpdaterJobName "$selfJob" -ManagerImage $iuImg -RunningCode $iuCode -Ring $ring -Source $updSource `
                         -KeyState $iuKs -Key $iuKey -SqlServer $iuSrv -SqlDatabase $iuDb -AgentPool "$($env:PIM_ACR_AGENT_POOL)" -Kv $iuKv
            # a 15-minute check says a change at once, and why there is no job only when that is news (or hourly)
            # IU-WARNING-KEPT-1: EVERY state other than "the job is set up and runs" (ok / changed) is the note -- reported as the
            # heartbeat's imageUpdateWarning in plain words, and cleared by the first run that finds the job standing
            $iuNote = $(if ($iuRes.state -in @('ok', 'changed')) { '' } else { "$($iuRes.detail)" })
            $iuDue = $false
            $iuOld = $script:PimIuOld
            if (-not $AfterRoll -and $iuCs) { $iuDue = Test-PimIuStateDue -Stored $iuOld -StateKey (Get-PimIuStateKey -Job $iuRes.job -Note $iuNote -Unread ("$($iuRes.state)" -eq 'error')) }
            # IU-SELF-RECORD-1: the job itself moved (the tool's swap, or this converge) and the record still names its old image, or
            # leaves it out = read again NOW; its entry is then rewritten from the live read (the tool's layer proof), never kept
            if (-not $AfterRoll -and $iuCs -and $iuSt -and -not $iuDue -and (Test-PimIuOwnRecordStale -Job $iuRes.job -RunningImages @(Get-PimUpdateStateField -Object $iuSt -Key 'runningImages' | Where-Object { $_ }))) { $iuDue = $true }
            foreach ($l in @($iuRes.lines)) { if (-not $Quiet -or $l.level -eq 'changed' -or ($l.level -eq 'warn' -and $iuDue)) { Say "shared image update ($When): $($l.text)" $(switch ($l.level) { 'changed' { 'Cyan' } 'warn' { 'Yellow' } default { 'DarkGray' } }) } }
            $script:PimIuJob = $iuRes.job; $script:PimIuKey = $iuKey; $script:PimIuLastRun = $iuRes.lastRun
            $script:PimIuNote = $iuNote; $script:PimIuDecided = $true; $script:PimIuState = "$($iuRes.state)"; $script:PimIuHeld = "$($iuRes.held)"; $script:PimIuPutBack = "$($iuRes.putBack)"
            if (@($iuRes.corrected).Count) { $script:PimIuCorrected = @($iuRes.corrected); $iuDue = $true }
            $script:PimIuRefused = "$($iuRes.refused)"
            $script:PimIuWaits = @(@($iuRes.waits) | Where-Object { $_ -in @('IU_STAGE', 'IU_CHANNEL', 'IU_IMAGE_MAP') })
            if ("$($iuOld.refused)" -cne $script:PimIuRefused -or "$($iuOld.waits)" -cne ($script:PimIuWaits -join ', ') -or "$($iuOld.phaseKey)" -cne (Get-PimIuPhaseKey -Job $iuRes.job)) { $iuDue = $true }
            if ($AfterRoll) { if (-not $iuRes.tagsOk) { $script:PimIuPhaseHold = $true; Say 'shared image update: the mid-roll marker stays on until the code version tags are written (the next check)' 'Yellow' } }
            elseif ($selfJob -and $iuRes.tagsOk) {
                $iuSelf = Invoke-PimArm -Method GET -ApiVersion $script:PimAcaApi -Path (Get-PimIuResourceId -SubscriptionId $sub -ResourceGroup $rg -Kind job -Name $selfJob)
                $iuPh = Get-PimIuTagValue -Tags $iuSelf.tags -Name (Get-PimIuTagNames).phase
                # the executions again, right before it is cleared: a run that started meanwhile may have set it (this step takes a while)
                $iuNow = $null
                if (Test-PimIuPhaseStale -Phase $iuPh -OtherRunning $iuOther -RunStartUtc $script:PimUpdateStartedUtc) {
                    try { $iuNow = Get-PimUpdateNowOtherRunning -OwnExecution $unOwnExec -Executions (ConvertTo-PimUpdateNowExecutions -Items (Invoke-PimArm -Method GET -Path "/subscriptions/$sub/resourceGroups/$rg/providers/Microsoft.App/jobs/$selfJob/executions" -ApiVersion $script:PimAcaApi)) } catch { $iuNow = $null }
                }
                if (Test-PimIuPhaseStale -Phase $iuPh -OtherRunning $iuNow -RunStartUtc $script:PimUpdateStartedUtc) {
                    $iuClr = Set-PimIuUpdaterPhase -SubscriptionId $sub -ResourceGroup $rg -JobName $selfJob -Phase 'idle'
                    Say "shared image update: a mid-roll marker ('$iuPh') no run owns -- $($iuClr.detail)" $(if ($iuClr.ok) { 'DarkGray' } else { 'Yellow' })
                }
            }
            if ($iuDue) { Save-PimUpdaterRunningImages -Quiet:$Quiet }
        } catch {
            if ($AfterRoll) { $script:PimIuPhaseHold = $true }   # the tags are not known to be right: the marker stays on
            Say "shared image update ($When): not checked ($((("$($_.Exception.Message)") -split "`n")[0])) -- the update is not affected" 'Yellow'
        }
    }
}
function Get-PimUpdaterHealthText {
    <# PURE. BUG-IU-ROLL-TRUTH-1: the run's health line. -Component = Invoke-PimUpdaterSharedImageComponent's answer; -SelfDeferred = why
       this update job could not move itself ('' = it did). What did not follow is NAMED; "every job" is said only when it is true. #>
    param([AllowNull()][object]$Component, [AllowEmptyString()][string]$SelfDeferred = '')
    $h = 'the Manager runs a healthy revision'; $p = @()
    if ($Component -and "$($Component.failed)".Trim()) { $p += "$($Component.job) is NOT on the new build yet ($($Component.failed)); the 15-minute check tries again" }
    elseif ($Component -and "$($Component.waits)".Trim()) { $p += "$($Component.waits); the 15-minute check moves it" }
    elseif ($Component -and "$($Component.held)".Trim()) { $p += "$($Component.job) keeps its earlier image on purpose ($($Component.held)) until a newer image or version comes" }
    if ("$SelfDeferred".Trim()) { $p += 'this update job itself is still on its previous build and moves at its next run' }
    if ($p.Count) { return "$h; $($p -join '; '); the other jobs are on the new build" }
    return "$h; every job is on the new build"
}
function Invoke-PimUpdaterSharedImageComponent {
    <#
      DEPLOY-3 v2 (framework, clarified 2026-12-17): the shared image-update job runs the release image, so it is a component of the
      release like every other one -- moved and READ BACK (its template names -TargetImage, provisioning ended well) before this
      job moves itself. Its own step does the move (tags, settings and image together, never while it runs); where that step leaves
      the job out (no key any more, its settings cannot be built), its image is moved as any other job's is.
      -> @{ job; failed; waits }: both '' = it is on the release, or this install has no such job. waits = it runs right now (asked
      again every 30 s, -Tries times): not a failed update, the 15-minute check moves it; this job then waits too. failed = said and
      reported, and this job still moves itself (DEPLOY-3, Invardia ruling 2026-12-17).
      Adoption off = nothing (the job is then rolled with the others). Never throws.
    #>
    param([Parameter(Mandatory)][string]$TargetImage, [AllowEmptyString()][string]$CodeVersion = '', [int]$Tries = 5, [int]$TimeoutSeconds = 30)
    $o = @{ job = ''; failed = ''; waits = ''; held = '' }; $icWhy = ''
    if ($script:PimIuAdopt) { $o.job = Get-PimIuDefaultJobName } else { return $o }
    $icJob = $o.job
    for ($icN = 1; ; $icN++) {
        Invoke-PimUpdaterSharedImageStep -When 'after the roll' -AfterRoll
        $icNv = $null
        try { $icNv = @(Get-PimAcaNotVerified -SubscriptionId $sub -ResourceGroup $rg -TargetImage $TargetImage -Jobs @($icJob) -TimeoutSeconds $TimeoutSeconds) } catch { $icNv = @([pscustomobject]@{ name = $icJob; why = "could not be read ($((("$($_.Exception.Message)") -split "`n")[0]))" }) }
        if ($icNv.Count -and $script:PimIuState -eq 'none') {
            try {
                # DEPLOY-3 (clarified 2026-12-19): never moved while it runs, here either; its runs not readable = not moved
                $icEx = @(Invoke-PimArm -Method GET -ApiVersion $script:PimAcaApi -Path "/subscriptions/$sub/resourceGroups/$rg/providers/Microsoft.App/jobs/$icJob/executions" -All | Where-Object { $_ -and "$($_.properties.status)" -in 'Running', 'Processing' })
                if ($icEx.Count) { $icWhy = "it is running ($($icEx[0].name))"; if ($icN -lt $Tries) { Start-Sleep -Seconds 30; continue }; $o.waits = "$icJob is not on the new build yet ($icWhy)"; return $o }
                [void](Invoke-PimArmBusyRetry -Write { Set-PimAcaJobImage -SubscriptionId $sub -ResourceGroup $rg -Name $icJob -Image $TargetImage -CodeVersion $CodeVersion })
                $icNv = @(Get-PimAcaNotVerified -SubscriptionId $sub -ResourceGroup $rg -TargetImage $TargetImage -Jobs @($icJob) -TimeoutSeconds $TimeoutSeconds)
            } catch { $icNv = @([pscustomobject]@{ name = $icJob; why = "its image was not written ($((("$($_.Exception.Message)") -split "`n")[0]))" }) }
        }
        if (-not $icNv.Count) { return $o }
        # put back on the RELEASED image in this very step: it is on the release, named by its digest
        if ($script:PimIuState -eq 'changed' -and "$($script:PimIuPutBack)") { return $o }
        # it keeps its earlier image on purpose (its own newer one broke): not a component that failed to roll
        if ($script:PimIuState -in 'ok', 'changed' -and "$($script:PimIuHeld)") { $o.held = "$($script:PimIuHeld)"; return $o }
        $icWhy = "$($icNv[0].why)"
        if ($script:PimIuState -ne 'waiting' -or $icN -ge $Tries) { break }
        Start-Sleep -Seconds 30
    }
    if ($script:PimIuState -eq 'waiting') { $o.waits = "$icJob is not on the new build yet ($icWhy; $($script:PimIuNote))" } else { $o.failed = $icWhy }
    # the record of THIS run names it (imageUpdateWarning), also when the step itself broke or an earlier check of the run was good
    if ($o.failed -and -not "$($script:PimIuNote)".Trim()) { $script:PimIuNote = "not on the new version yet -- $icWhy; the next 15-minute check tries again"; $script:PimIuDecided = $true }
    return $o
}
function Invoke-PimUpdaterEngineCheck {
    <#
      ENGINE-STOPPED-NOTICE-1 (3.1.99, engine/_shared/PIM-EngineStopped.ps1): is the engine standing still? Asked on every 15-minute check,
      right after the scan that stops runs that never started or hang (-Scan = its answer). The report goes to Invardia from THIS job
      (the install key, the same path as the heartbeat after an update), so it goes while the engine is down. On, unless a
      person stored engine=off (ENGINE-REPORT-ON-1); the one start of a standing engine does not depend on that. Never affects the update.
    #>
    param([AllowEmptyString()][string]$Cs = '', [AllowNull()][object]$Scan)
    if (-not "$Cs".Trim()) { Say 'engine check: not run -- no store' 'DarkGray'; return }
    try {
        $ecBase = "/subscriptions/$sub/resourceGroups/$rg/providers/Microsoft.App/jobs"; $ecCs = "$Cs"
        $ecPlanned = { param($Job)
            $f = @{}
            $f.updaterRunning = Get-PimUpdateNowOtherRunning -Executions $unExecs -OwnExecution $unOwnExec
            try { $f.schemaHold = [bool](Test-PimSchemaHoldActive -Record (Get-PimSqlSetting -ConnectionString $ecCs -Name (Get-PimSchemaHoldSettingName))).active } catch { }
            # only a roll (or a deployment) explains a standing engine, never an update run that did nothing
            try { $us = ConvertFrom-PimUpdateNowStored (Get-PimSqlSetting -ConnectionString $ecCs -Name (Get-PimUpdateStateSettingName))   # throws when not read
                  $f.updateEndedUtc = $(if ($us -and ("$(Get-PimUpdateStateField -Object $us -Key 'action')" -eq 'rolled' -or "$(Get-PimUpdateStateField -Object $us -Key 'kind')" -eq 'deploy')) { Get-PimUpdateStateField -Object $us -Key 'tsUtc' } else { '' }) } catch { }
            if ($script:PimIuAdopt) { try { $iu = $null; try { $iu = Invoke-PimArm -Method GET -Path "$ecBase/$(Get-PimIuDefaultJobName)" -ApiVersion $script:PimAcaApi } catch { if ("$($_.Exception.Message)" -notmatch '(?i)HTTP 404|NotFound') { throw } }
                  $f.swapPhase = "$(if ($iu) { Get-PimIuTagValue -Tags $iu.tags -Name 'invardia-iu-phase' })"; $f.swapUtc = "$(if ($iu) { Get-PimIuTagValue -Tags $iu.tags -Name 'invardia-iu-at' })" } catch { } } else { $f.swapPhase = ''; $f.swapUtc = '' }   # SHARED-IMAGE-JOB-ADOPT-1 off: no shared job, nothing is swapped
            $sw = Get-PimUpdaterSwitchState; if ($sw.read) { $f.jobsOff = [bool](@($sw.off) -contains 'scheduler.jobs') }
            if ($Job) {
                $f.suspended = [bool]("$($Job.properties.runningState) $($Job.properties.runningStatus)" -match '(?i)suspended' -or "$($Job.properties.configuration.triggerType)" -ne 'Schedule')
                if ($Job.systemData -and $Job.systemData.createdAt) { $f.installedUtc = $Job.systemData.createdAt }
            }
            try { if (-not (Get-Command Test-PimDemoModeValue -ErrorAction SilentlyContinue)) { . (Join-Path $solRoot 'engine\_shared\PIM-DemoMode.ps1') }; $f.demo = [bool](Test-PimDemoModeValue (Get-PimSqlSetting -ConnectionString $ecCs -Name 'DemoMode')) } catch { }
            $f }
        $ec = Invoke-PimEngineStoppedCheck -NotStopped @(if ($Scan) { $Scan.stopFailed }) -ReadPlanned $ecPlanned `
            -ReadJob { Invoke-PimArm -Method GET -Path "$ecBase/$tickJob" -ApiVersion $script:PimAcaApi } `
            -ReadExecutions { ,@(Invoke-PimArm -Method GET -Path "$ecBase/$tickJob/executions" -ApiVersion $script:PimAcaApi -All) } `
            -ReadLocks { ConvertFrom-PimLocksJson -Strict -Value (Get-PimSqlSettingRaw -ConnectionString $ecCs -Name 'SchedulerLocks') } `
            -GetSetting { Get-PimSqlSetting -ConnectionString $ecCs -Name (Get-PimEngineStoppedSettingName) } `
            -SetSetting { param($v) Set-PimSqlSetting -ConnectionString $ecCs -Name (Get-PimEngineStoppedSettingName) -ValueJson (ConvertTo-Json -InputObject $v -Depth 4 -Compress) } `
            -Start { Start-PimAcaJobExecution -SubscriptionId $sub -ResourceGroup $rg -Name $tickJob -Waits @(0) }
        foreach ($l in $ec.lines) { Say "engine check: $l" 'Yellow' }
        if (-not (Get-Command Test-PimUplinkStateFieldOn -ErrorAction SilentlyContinue)) { . (Join-Path $solRoot 'engine\_shared\PIM-Uplink.ps1') }
        if (Get-Command Update-PimUplinkSwitchCache -ErrorAction SilentlyContinue) { [void](Update-PimUplinkSwitchCache -ConnectionString "$ecCs") }
        if (Test-PimUplinkStateFieldOn -Value (Get-PimUplinkSwitchText -Name 'ENGINE')) {
            if (Get-Command Update-PimUpdaterReportSwitches -ErrorAction SilentlyContinue) { Update-PimUpdaterReportSwitches -Cs "$ecCs" }
            $ecSent = Send-PimUplinkPostUpdateHeartbeat -Version "$($script:PimRunningVersion)" -By 'updater (engine check)' -EngineFact $ec.field -Log { }
            if (-not $ecSent.sent) { Say "engine check: not reported to Invardia -- $($ecSent.reason)" 'DarkGray' }
        }
    } catch { Say "engine check: not run ($((("$($_.Exception.Message)") -split "`n")[0]))" 'DarkGray' }
}
function Save-PimUpdaterCheckTime {
    <#
      UPDATE-TRACK: a 15-minute check that found nothing is no run, but it is the updater's sign of life: its time goes into the LAST
      run's record (UpdateState.lastCheckUtc; the heartbeat's lastUpdaterRunUtc), nothing else in it changes. No run yet, or
      another updater run works (it writes the record itself) = nothing written. A failed write is said; never fails the check.
    #>
    param([AllowEmptyString()][string]$Cs = '')
    if (-not "$Cs".Trim() -or (Get-PimUpdateNowOtherRunning -Executions $unExecs -OwnExecution $unOwnExec) -eq $true) { return }
    try {
        $ctRec = Read-PimUpdateState -ConnectionString $Cs
        if (-not $ctRec -or "$(Get-PimUpdateStateField -Object $ctRec -Key 'kind')" -ne 'run') { return }
        $ctRec | Add-Member -NotePropertyName 'lastCheckUtc' -NotePropertyValue ([datetime]::UtcNow.ToString('o')) -Force
        $ctSave = Save-PimUpdateState -ConnectionString $Cs -Record $ctRec
        if (-not $ctSave.ok) { Say "update state: the time of this check was not recorded ($($ctSave.reason))" 'DarkGray' }
    } catch { Say "update state: the time of this check was not recorded ($((("$($_.Exception.Message)") -split "`n")[0]))" 'DarkGray' }
}
Invoke-PimUpdaterSharedImageStep -When $(if ($unKind.kind -eq 'quick') { '15-minute check' } else { "$($unKind.kind) run" }) -Quiet:($unKind.kind -eq 'quick')
if ($unKind.kind -eq 'quick') {
    $unCs = Get-PimUpdaterStoreCsHealed
    # STUCK-RUN-TELEMETRY-1 (3) (owner 2026-11-28): every 15 minutes, not only while an update waits -- silent when nothing has
    # been Running 10+ min, so the quick check stays ONE line on a quiet install
    # NEVER-STARTED-RESTART-1 (SUP-2026-01221): here, and only here, the job of a stopped never-started run is started once again
    if (Get-Command Invoke-PimUpdaterNeverStartedScan -ErrorAction SilentlyContinue) { $unScan = Invoke-PimUpdaterNeverStartedScan -Cs "$unCs" -Restart } else { $unScan = $null }
    Invoke-PimUpdaterEngineCheck -Cs "$unCs" -Scan $unScan
    # PLATFORM-EVENT-NOTICE-1: Azure's own record of a run it stopped (an eviction, maintenance, an outage); silent when none
    if (Get-Command Invoke-PimUpdaterPlatformEventScan -ErrorAction SilentlyContinue) { $null = Invoke-PimUpdaterPlatformEventScan -Cs "$unCs" }
    . (Join-Path $solRoot 'engine\_shared\PIM-LicenceRequest.ps1')   # Invoke-PimLicenceHttp (the manifest read of the approval)
    . (Join-Path $solRoot 'engine\_shared\PIM-InvardiaUpdate.ps1')   # the install key + the signal call
    $unKey = ''; $unStrict = $false; $unStrictUntil = ''
    if ("$unCs".Trim()) {
        $unKey = Resolve-PimInvardiaInstallKey -GetSetting { param($n) Get-PimSqlSetting -ConnectionString $unCs -Name $n }
        # OWNER 2026-11-09: "strict mode can never block an update" / "we have no guards anywhere that blocks updates.
        # strict mode lowers guards in the solution". Guard Strict mode is NOT read here and never holds an update; it only
        # warns in the Manager and changes no limit (PIM-GuardLimits.ps1). (Was: framework 8.18 "an update-now waits while Strict".)
    } else { $unKey = Resolve-PimInvardiaInstallKey -GetSetting $null }
    $unBase = ''; if ("$unCs".Trim()) { try { $unBase = "$(Get-PimSqlSetting -ConnectionString $unCs -Name 'LicenceRequestBaseUrl')".Trim() } catch { } }
    $unRingN = -1; [void][int]::TryParse($ring, [ref]$unRingN)
    # UPDATE-NOW-HEAD: the quick check is POST /head with the licence text exactly as the manifest pull sends it, and the
    # install's lasting id (READ only, never created here). Neither is ever written to a line.
    $unLic = ''; $unIid = ''
    if ("$unCs".Trim()) {
        try { $unLic = ConvertTo-PimInvardiaLicenceText -Value (Get-PimSqlSetting -ConnectionString $unCs -Name 'License') } catch { $unLic = '' }
        if (Get-Command Resolve-PimInvardiaInstallId -ErrorAction SilentlyContinue) { try { $unIid = Resolve-PimInvardiaInstallId -GetSetting { param($n) Get-PimSqlSetting -ConnectionString $unCs -Name $n } } catch { $unIid = '' } }
    }
    # 🔒 No store = no state = "at most once per raisedAt" cannot be promised: the signal is not acted on (said in the line).
    $unGet = $(if ("$unCs".Trim()) { { Get-PimSqlSetting -ConnectionString $unCs -Name (Get-PimUpdateNowStateName) } } else { $null })
    $unSet = $(if ("$unCs".Trim()) { { param($o) Set-PimSqlSetting -ConnectionString $unCs -Name (Get-PimUpdateNowStateName) -ValueJson (ConvertTo-Json -InputObject $o -Depth 5 -Compress) } } else { $null })
    # COMMUNITY-CLAIM-ON-YES (Invardia 2026-11-11): the SAME POST /head for both editions -- Pro sends kind code + its licence
    # (unchanged); a Community install with its key sends kind community and no licence (Get-PimUpdateNowHeadKind), and
    # Invardia answers the "Update now" mark. No key = no call (Invoke-PimUpdateNowQuickCheck's own gate).
    $unHeadKind = Get-PimUpdateNowHeadKind -UpdateSource $updSource
    # RING-AUTHORITY-1: a Pro install's /head was asked ONCE above, ring-less (Resolve-PimInvardiaRingAuthority) -- that answer
    # IS the quick check's answer ($unRingN is already the ring it named). A Community install asks with its own channel ring.
    # REVIEW-3182-MINORS B4 (3.1.88): a malformed ring check (or a licence that could not be read) gives the quick check NO
    # answer -- never the doubtful 200 body (Get-PimUpdateNowHeadAnswer)
    $unOff = Test-PimUpdaterTellsUpdatesOff
    $unHeadSel = Get-PimUpdateNowHeadAnswer -RingAuth $script:PimRingAuth -HeadKind $unHeadKind
    $unHead = { if ($unHeadSel.use -ne 'ask') { $unHeadSel.answer }
                elseif ($unRingN -lt 0 -or $unRingN -gt 3) { @{ status = 0 } }
                else { $unHh = Invoke-PimInvardiaUpdateHead -BaseUrl $unBase -InstallKey $unKey -LicenceText $unLic -Ring $unRingN -InstallId $unIid -Kind $unHeadKind -RunningVersion "$($script:PimRunningVersion)" -FeatureUpdatesOff $unOff; if ($unHh.busy) { $script:PimInvardiaBusy = $true }; $unHh } }
    $unQ = Invoke-PimUpdateNowQuickCheck -Enabled $unEnabled -InstallKey $unKey -Ring $ring -RunningVersion "$($script:PimRunningVersion)" `
               -Hold ("$($env:PIM_UPDATE_HOLD)".Trim() -eq '1') -StrictActive $unStrict -StrictUntil $unStrictUntil `
               -Head $unHead -ToldUpdatesOff $unOff `
               -Signal { param($et) if ($unRingN -lt 0 -or $unRingN -gt 3 -or ($script:PimRingAuth -and $script:PimRingAuth.busy)) { @{ status = 0 } } else { Invoke-PimInvardiaUpdateSignal -BaseUrl $unBase -InstallKey $unKey -Ring $unRingN -ETag $et } } `
               -UpdateWindow "$($env:PIM_UPDATE_WINDOW)" -NightlyUtc $unNightly `
               -GetState $unGet -SetState $unSet `
               -IsRunning { Get-PimUpdateNowOtherRunning -Executions $unExecs -OwnExecution $unOwnExec } `
               -OtherGoesFirst { Get-PimUpdateNowOtherGoesFirst -Executions $unExecs -OwnExecution $unOwnExec } `
               -Switches {
                   # UPDATE-NOW-FORCE-1: the customer's own switches, read ONLY when a force arrived. This execution runs, so the
                   # updater job is not disabled. Unreadable = $null = FAIL CLOSED: the force is not started (L-F13: the quick
                   # check refuses on $null / a throw, Invoke-PimUpdateNowQuickCheck).
                   # The SAME read as for every other update (Get-PimUpdaterSwitchState): one meaning of "nobody stored it".
                   $fSw = Get-PimUpdaterSwitchState
                   if (-not $fSw.read) { return $null }
                   @{ updates = (@($fSw.off) -notcontains 'updates.invardia'); jobs = (@($fSw.off) -notcontains 'scheduler.jobs'); updaterDisabled = $false }
               }
    # UPDATE-NOW-FORCE-1 point 6: a force refused by the customer's own switch is reported AT ONCE (once per raisedAt) --
    # the heartbeat carries UpdatePending.force { outcome refused; switches }; never a silent skip.
    if ($unQ.forceRefused) {
        Say $unQ.line 'Yellow'
        [void](Write-PimUpdaterOrderAudit -Signal $unQ.signal -Outcome 'refused' -Switches @($unQ.forceSwitches))
        if ($unQ.forceReport -and -not (Get-Command Send-PimUplinkPostUpdateHeartbeat -ErrorAction SilentlyContinue)) { try { . (Join-Path $solRoot 'engine\_shared\PIM-Uplink.ps1') } catch { Say "force refused: the report could not be loaded ($($_.Exception.Message)) -- the hourly heartbeat carries it" 'Yellow' } }
        if ($unQ.forceReport) { Update-PimUpdaterReportSwitches -Cs "$unCs" }
        if ($unQ.forceReport -and (Get-Command Send-PimUplinkPostUpdateHeartbeat -ErrorAction SilentlyContinue)) { [void](Send-PimUplinkPostUpdateHeartbeat -Version "$($script:PimRunningVersion)" -By 'updater (force refused)' -Log { param($l) Say $l 'DarkGray' }) }
        exit 0
    }
    # review A M2: a force this install acted on whose update did not land is reported AT ONCE as failed (once: the state keeps
    # 'failed'); the run then goes on as a normal quick slot (the nightly run or a retry takes the update)
    if ($unQ.forceFailed) {
        Say 'update now: the FORCED update did not land (outcome failed) -- reported to Invardia at once' 'Yellow'
        if (-not (Get-Command Send-PimUplinkPostUpdateHeartbeat -ErrorAction SilentlyContinue)) { try { . (Join-Path $solRoot 'engine\_shared\PIM-Uplink.ps1') } catch { } }
        Update-PimUpdaterReportSwitches -Cs "$unCs"
        if (Get-Command Send-PimUplinkPostUpdateHeartbeat -ErrorAction SilentlyContinue) { [void](Send-PimUplinkPostUpdateHeartbeat -Version "$($script:PimRunningVersion)" -By 'updater (force failed)' -Log { param($l) Say $l 'DarkGray' }) }
    }
    # UPDATES-SWITCH-SECURITY-1 (review 3.1.97): the 15-minute check does NOT judge the customer's updates switch. Its version comes
    # from /head, which is not signed, so the release's lane (security / feature) is not known here; stopping here would hold a
    # security release until the nightly run (SEC-LANE-1: "the next 15-minute check"). The run goes on, and the switch is decided
    # where the VERIFIED signed manifest is read (the archive fetch and the one gate every plan passes, both with -Lane): a feature
    # release under a marked OFF is stopped there, and recorded there (UpdateState updatesOff). Nothing is written or audited as
    # 'refused' here for a version whose lane is not known yet.
    $unSwStop = $false
    if (-not $unQ.run) {
        # ROLL-RETRY-1: a roll the schema quiesce HELD (UpdateState 'schema' / 'waiting') is retried HERE, on the next
        # 15-minute run, when the ring's head is ahead of the running version -- the same path as the nightly (no exit below),
        # the same quiesce rule with a shorter wait (Invoke-PimUpdaterSchemaQuiesce reads $script:PimUpdateRollRetry), never
        # a major jump, never while another updater execution runs. An expedite keeps its own path (the line above).
        # BUILD-TRANSIENT-1: a build that failed on a passing registry fault (UpdateState 'built' / 'failed' with a retry that
        # says willRetry) is retried by the same decision (reason 'build-retry'); the 3rd failing attempt stops the retries.
        $unRt = $null; $unRtAp = $null
        # SEC-PATCH-PIPELINE-1 pt 9: UPDATE NOW off = security only -- no roll retry, no legacy-owner full run, nothing more
        # read here (those are feature work; the nightly run takes them, as before).
        if ($unEnabled -and "$unCs".Trim()) {
            try {
                $unRtState = Read-PimUpdateState -ConnectionString $unCs
                $unRtHead = $(if ($null -ne $unQ.signal -and "$($unQ.signal.source)" -eq 'head') { "$($unQ.signal.version)" } else { '' })
                $unRtExp = [bool]($null -ne $unQ.signal -and $unQ.signal.updateNow -and -not $unSwStop)
                $unRtArgs = @{ State = $unRtState; RunningVersion = "$($script:PimRunningVersion)"; Expedite = $unRtExp
                               Hold = ("$($env:PIM_UPDATE_HOLD)".Trim() -eq '1'); OtherRunning = (Get-PimUpdateNowOtherGoesFirst -Executions $unExecs -OwnExecution $unOwnExec) }
                $unRt = Get-PimUpdateRetryDecision @unRtArgs -HeadVersion $unRtHead
                $unRtAp = $null
                if ($unRt.reason -eq 'no-head') {
                    # /head gave no version (an older Invardia, or no answer): the ring's signed manifest names the head
                    $unRtAp = Get-PimUpdateNowRingApproval -Cs $unCs
                    $unRt = Get-PimUpdateRetryDecision @unRtArgs -HeadVersion "$($unRtAp.version)"
                }
                if ($unRt.retry) {
                    # the RING stays the authority: the version it approves now must itself be ahead and not a major jump
                    if ($null -eq $unRtAp) { $unRtAp = Get-PimUpdateNowRingApproval -Cs $unCs }
                    $unRt2 = Get-PimUpdateRetryDecision @unRtArgs -HeadVersion "$($unRtAp.version)"
                    if (-not $unRt2.retry) { $unRt = $unRt2; $unRt.line = "$($unRt2.line) (the ring's approval: $($unRtAp.reason))" }
                    elseif ($unRt.reason -eq 'retry' -and $unRt2.reason -ne 'retry') {
                        # SCHEMA-FOLLOWUP-1: /head is ahead but the RING approves only the running version -- that is not a
                        # held schema step of the running version (schema-pending is decided on the head alone); no retry here
                        $unRt = $unRt2; $unRt.retry = $false; $unRt.reason = 'not-ahead'
                        $unRt.line = "update retry: the roll held by a running job is not retried -- the ring approves $($unRtAp.version), not ahead of the running $($script:PimRunningVersion); nothing to do (the ring's approval: $($unRtAp.reason))"
                    }
                }
            } catch { $unRt = $null }
        }
        # UPDATES-SWITCH-SECURITY-1 (review 3.1.97): a held or failed update is retried here as before; whether the customer's switch
        # stops it is decided by the run's verified-manifest gate (with the lane), never on /head's unsigned version here.
        # LEGACY-FAST-1 (3.1.49, live finding): the Support app's legacy db_owner step (2h-bis, after the web trim) runs only in
        # a FULL run, and at the installs every full run fell inside an open support session. When it is PENDING (the last trim
        # held SQL-SUPPORT-OWNER and the job's answer is none / open-session, or a restore is pending; a 'not yet' answer waits
        # a day) and NO support session is open now (this run's consent read, $scRun), this 15-minute run takes the full path
        # ONCE -- the same path and guards as ROLL-RETRY-1 (never while another updater execution runs, never held, an expedite
        # keeps its own path), at most once an hour (SupportLegacyOwnerAttempt). Reads only the recorded state; no roll unless
        # one is due anyway. Nothing pending = no line, nothing else read.
        $unLo = $null
        if ($unEnabled -and -not ($unRt -and $unRt.retry) -and "$unCs".Trim()) {
            try {
                $unLoTrim = Get-PimSqlSetting -ConnectionString $unCs -Name (Get-PimWebTrimSettingName)
                $unLoRec = Get-PimSqlSetting -ConnectionString $unCs -Name (Get-PimSupportLegacyOwnerSettingName)
                $unLoAtt = $null
                $unLoJit = $null; try { if ($scRun -and $scRun.record) { $unLoJit = $scRun.record.jitOpen } } catch { $unLoJit = $null }
                $unLoArgs = @{ TrimRecord = $unLoTrim; Record = $unLoRec; JitOpen = $unLoJit; Expedite = [bool]($null -ne $unQ.signal -and $unQ.signal.updateNow -and -not $unSwStop)
                               Hold = ("$($env:PIM_UPDATE_HOLD)".Trim() -eq '1'); OtherRunning = (Get-PimUpdateNowOtherGoesFirst -Executions $unExecs -OwnExecution $unOwnExec); Mode = "$($env:PIM_SUPPORT_LEGACY_OWNER)" }
                $unLo = Get-PimSupportLegacyOwnerQuickDecision @unLoArgs
                if ($unLo.retry) {
                    # pending: the last attempt is read only now (an install with nothing pending never reads it)
                    $unLoAtt = Get-PimSqlSetting -ConnectionString $unCs -Name (Get-PimSupportLegacyOwnerAttemptSettingName)
                    $unLo = Get-PimSupportLegacyOwnerQuickDecision @unLoArgs -Attempt $unLoAtt
                }
                if ($unLo.retry) { $unRt = [pscustomobject]@{ retry = $true; reason = 'legacy-owner-pending'; line = "$($unLo.line)"; heldUtc = $null; headVersion = ''; waitMinutes = (Get-PimUpdateRetryQuiesceWaitMinutes); attempt = 0 } }
                elseif ("$($unLo.line)") { Say $unLo.line 'DarkGray' }
            } catch { $unLo = $null }
        }
        # UPDATE-WAY-BACK-1: PIM Manager does not work and the version before is not back yet -- this check tries again
        if ($unEnabled -and -not ($unRt -and $unRt.retry) -and "$unCs".Trim()) {
            $unWb = Get-PimUpdateWayBackRetry -Record (Read-PimUpdaterBroken) -OtherRunning (Get-PimUpdateNowOtherGoesFirst -Executions $unExecs -OwnExecution $unOwnExec)
            if ($unWb.retry) { $unRt = [pscustomobject]@{ retry = $true; reason = 'way-back'; line = $unWb.line; heldUtc = $null; headVersion = ''; waitMinutes = (Get-PimUpdateRetryQuiesceWaitMinutes); attempt = 0 } }
        }
        # UPDATE-GOES-ON-1: an update that was stopped before it could record its end is finished here, at most three runs in all. After
        # that no 15-minute check runs a whole update for it (also not for an older record of a held roll): that is said once, on the page,
        # by mail and to Invardia, and the nightly run tries it.
        $unGo = $null; $unGoRec = $null
        if ("$unCs".Trim()) {
            try {
                $unGoRec = Read-PimUpdaterOpenRun; $unGoSw = Get-PimUpdaterSwitchState   # it also reads $script:PimUpdateBegun
                $unGoArgs = @{ Record = $unGoRec; BegunVersion = "$($script:PimUpdateBegun)"; BegunUtc = $script:PimUpdateBegunUtc; Outcome = (Read-PimUpdaterOpenRunOutcome); Executions = $unExecs; RunningVersion = "$($script:PimRunningVersion)"; UpdatesOff = [bool](-not $unGoSw.read -or @($unGoSw.off).Count)
                               OwnExecution = $unOwnExec; Hold = ("$($env:PIM_UPDATE_HOLD)".Trim() -eq '1')
                               Broken = (Read-PimUpdaterBroken); FirstStart = (ConvertFrom-PimUpdateFirstStart -Stored (Get-PimSqlSettingRaw -ConnectionString $unCs -Name (Get-PimUpdateFirstStartSetting))) }
                $unGo = Get-PimUpdateOpenRunDecision @unGoArgs
                if ($unGo.reason -eq 'ask' -and $unEnabled -and -not ($unRt -and $unRt.retry)) {
                    if ($null -eq $unRtAp) { $unRtAp = Get-PimUpdateNowRingApproval -Cs $unCs }
                    $unGo = Get-PimUpdateOpenRunDecision @unGoArgs -ApprovedVersion "$($unRtAp.version)"
                }
                if ($unGo.reason -eq 'ended') {
                    # the run ended by itself and only its note was left behind
                    Say "the note of the update to version $($unGo.version) is cleared: that run ended by itself" 'DarkGray'
                    if ($unGoRec.version) { [void](Save-PimUpdaterOpenRun -Record $unGoRec -Ended) }
                    if ((Get-PimUpdateCodeVersion "$($script:PimUpdateBegun)") -eq (Get-PimUpdateCodeVersion $unGo.version)) { Set-PimSqlSetting -ConnectionString $unCs -Name 'UpdateBegun' -ValueJson '{"version":"","atUtc":""}'; $script:PimUpdateBegun = '' }
                }
            } catch { $unGo = $null; Say "an update that was stopped: not looked at ($((("$($_.Exception.Message)") -split "`n")[0]))" 'DarkGray' }
        }
        # ...and while another run works, whoever started it, this check does nothing about the update that stands open: the next one looks again
        if ($unGo -and ($unGo.spent -or $unGo.reason -eq 'busy') -and $unRt -and $unRt.retry -and "$($unRt.reason)" -ne 'way-back') { $unRt = $null }
        # that it is told is written down FIRST: if that is not possible nothing is told in this check, and the next one tries again
        $unGoTell = $false
        if ($unGo -and $unGo.tell -and -not $unRt.retry) {
            $unGoOff = ($unGoArgs.UpdatesOff -and (Get-PimUpdateCodeVersion "$($script:PimUpdateBegun)") -ne (Get-PimUpdateCodeVersion $unGo.version))   # one whose database step has started is finished all the same
            if ($null -eq $unRtAp -and -not $unGoOff -and -not $unGoArgs.Hold) { $unRtAp = Get-PimUpdateNowRingApproval -Cs $unCs }
            # Invardia asked to wait, or gave no answer: the next check tells it, as long as the note counts (48 hours). A night without an answer is recorded as its own failure
            if (-not ($script:PimInvardiaBusy -or ($script:PimRingAuth -and ($script:PimRingAuth.busy -or $script:PimRingAuth.malformed)) -or ($unRtAp -and $unRtAp.unread))) { $unGoRec.told = $true; $unGoTell = Save-PimUpdaterOpenRun -Record $unGoRec }
        }
        if ($unGoTell) {
            $unGoText = Get-PimUpdateOpenRunText -Version $unGo.version -Runs $unGo.runs -Step "$($unGoRec.step)" -RunningVersion "$($script:PimRunningVersion)" -Hold $unGoArgs.Hold -UpdatesOff $unGoOff -ApprovedVersion "$($unRtAp.version)" -Broken $unGoArgs.Broken
            Say $unGoText 'Red'
            # a run that never ended has no report of its own: one is opened for it and ends as failed, as every failed update (that opens the ticket)
            try { Start-PimUpdaterTrack; if ($script:PimUpdTrack) { [void](Open-PimUpdateTrack -Track $script:PimUpdTrack -FromVersion (Get-PimUpdTrackFromVersion) -ToVersion $unGo.version) } } catch { $script:PimUpdTrack = $null }
            # this check approves nothing by itself: what the record says about the approved version stays
            $unGoSt = Read-PimUpdateState -ConnectionString $unCs
            $script:PimRingApproved = "$(Get-PimUpdateStateField -Object $unGoSt -Key 'approvedVersion')"; $script:PimRingApprovedReason = "$(Get-PimUpdateStateField -Object $unGoSt -Key 'approvedReason')"
            Send-PimUpdateOutcome -Action 'none' -Outcome 'failed' -ToVersion $unGo.version -ErrorText $unGoText
            Send-PimUpdaterNotice -Key "$($unGo.version)|stopped" -Title "The update of PIM Manager to version $($unGo.version) could not be finished" -Detail $unGoText
            if (-not (Get-Command Send-PimUplinkPostUpdateHeartbeat -ErrorAction SilentlyContinue)) { try { . (Join-Path $solRoot 'engine\_shared\PIM-Uplink.ps1') } catch { } }
            Update-PimUpdaterReportSwitches -Cs "$unCs"
            if (Get-Command Send-PimUplinkPostUpdateHeartbeat -ErrorAction SilentlyContinue) { [void](Send-PimUplinkPostUpdateHeartbeat -Version "$($script:PimRunningVersion)" -By 'updater (update not finished)' -Log { param($l) Say $l 'DarkGray' }) }
        } elseif ($unGo -and -not ($unRt -and $unRt.retry) -and ($unGo.go -or ("$($unGo.line)" -and -not ($unRt -and "$($unRt.line)")))) {
            $unRt = [pscustomobject]@{ retry = [bool]$unGo.go; reason = 'stopped'; line = "$($unGo.line)"; heldUtc = $null; headVersion = ''; waitMinutes = (Get-PimUpdateRetryQuiesceWaitMinutes); attempt = 0 }
        }
        if ($unRt -and $unRt.retry -and "$($unRt.reason)" -ne 'way-back') {
            # counted BEFORE it starts, also an older retry (it takes the version the ring approves): a run that is stopped writes nothing afterwards
            $unGoOpen = [bool]($unGo -and $unGo.version -and $unGo.reason -in 'go', 'ask')
            $unGoTo = $(if ("$($unRt.reason)" -notin 'stopped', 'legacy-owner-pending') { Get-PimUpdateCodeVersion "$($unRtAp.version)" } elseif ($unGoOpen) { $unGo.version } else { '' })
            if ($unGoOpen -and -not $unGoRec.version) { $unGoRec.version = $unGo.version; $unGoRec.runs = $unGo.runs; $unGoRec.startedUtc = [datetime]::UtcNow.ToString('o') }
            if ($unGoTo -and -not (Start-PimUpdaterOpenRun -Version $unGoTo -From $unGoRec)) { Say 'the update is not tried again in this check: the start could not be written down (the next check looks again)' 'Yellow'; exit 0 }
        }
        if ($unRt -and $unRt.retry) {
            Say $unRt.line 'Cyan'
            $script:PimUpdateRollRetry = $unRt; $script:PimUpdateHeldStep = ("$($unRt.reason)" -eq 'schema-pending')
        } else {
            $unLine = $(if ($unRt -and "$($unRt.line)" -and -not $unSwStop) { "$($unRt.line)" } else { $unQ.line })
            # HB-TRUTH-1: only a readable "nothing new" is the updater's sign of life (Test-PimUpdaterCheckTimeDue)
            if (Test-PimUpdaterCheckTimeDue -Quick $unQ -DaysState "$($unDaysFact.state)") { Save-PimUpdaterCheckTime -Cs "$unCs" }
            if ("$($unDaysFact.state)" -eq 'unreadable') { Say "$unLine -- $($unDaysFact.line)" 'Yellow' } else { Say $unLine 'DarkGray' }
            # SUPPORT-READ-DEPLOY-EXISTING-1 (3.1.93): nothing to update -- the support read path is read at most once an hour and
            # caj-pim-support-query made when it is missing and its rights read ok (silent otherwise; never a role write)
            if (Get-Command Invoke-PimUpdaterSupportQueryQuick -ErrorAction SilentlyContinue) { Invoke-PimUpdaterSupportQueryQuick -When '15-minute check' }
            Invoke-PimUpdaterEngineSizeGuard -When '15-minute check'
            Set-PimUpdaterRunPoint -At 'end of the 15-minute check'
            exit 0
        }
    }
    # ROLL-RETRY-1: a retry runs the normal update below -- no signal is consumed, nothing is marked handled.
    if (-not $script:PimUpdateRollRetry) {
        if (-not $unSet) { Say 'update now: a signal, but there is no store to record it in (at most one update per signal) -- not started' 'Yellow'; exit 0 }
        if ($unQ.imagePatch) {
            # IPRC-HEAD-FAST-1: the slot was let through by /head's imagePatch -- the SAME install-side check of the SIGNED patch
            # the nightly uses decides (never the ring's approval: the ring serves another version). Not ok = nothing marked,
            # exit 0 (the next slot / the nightly run asks again). Ok = this run rolls ONLY that patch, on the image-only path.
            $unPa = Get-PimUpdateNowPatchApproval -Cs $unCs
            if (-not $unPa.ok) { Say "$($unPa.line)" 'DarkGray'; exit 0 }
            # never a force here (a force is a code release, not this path): no run is stopped; mark FIRST, update second
            $unPaMarked = Set-PimUpdateNowHandled -GetState $unGet -SetState $unSet -Signal $unQ.signal
            if (-not $unPaMarked) { Say 'update now: the start could not be recorded -- not started (the nightly run takes it)' 'Yellow'; exit 0 }
            Say $unQ.line 'Cyan'
            # (a Microsoft image for the same code, found by this check itself: nobody's 'update now' order -- no audit row for one)
            Say $unPa.line 'Cyan'
            $script:PimUpdateNowSignal = $unQ.signal
            $script:PimUpdateNowPatchOnly = [pscustomobject]@{ version = "$($unPa.version)"; patchOf = "$($unQ.patchOf)" }
        }
    }
    if (-not $script:PimUpdateRollRetry -and -not $script:PimUpdateNowPatchOnly) {
        $unAp = Get-PimUpdateNowRingApproval -Cs $unCs
        # 3.1.72 review N1/C1: a run let through by an IMAGE-ONLY signal (UPDATE NOW on or off) starts only when the ring
        # approves an image-only build of the RUNNING version; otherwise exit 0 below ("waits for the nightly window").
        $unAd = Get-PimUpdateNowApprovalDecision -SignalVersion "$($unQ.signal.version)" -ApprovedVersion "$($unAp.version)" -RunningVersion "$($script:PimRunningVersion)" -Ring $ring -ImageOnly ([bool](-not $unQ.force -and ($unQ.imageOnly -or $unQ.securityOnly)))   # review A H1: a force is a code release too (security-only / weekday installs included)
        if (-not $unAd.ok) { Say "$($unAd.line) ($($unAp.reason))" 'DarkGray'; exit 0 }
        # UPDATE-NOW v4 (Invardia 2026-12-23; owner: "running jobs will continue to run, as we rip and replace the image"): a force
        # NEVER stops a running run. It goes first, WAITS for the running PIM runs to end (bounded), and only then goes on -- BEFORE
        # the signal is marked handled, so a run still going at the end never uses up the force: "NOT updated: <job> still running",
        # nothing is started, and the next 15-minute check tries again.
        if ($unQ.force) {
            $script:PimUpdateForce = [pscustomobject]@{ reason = "$($unQ.forceReason)"; overriddenHold = [bool]$unQ.overriddenHold; raisedAt = $unQ.signal.raisedAt
                                                       sameCode = [bool]((ConvertTo-PimIuCodeVersion -Value "$($unAp.version)") -and (ConvertTo-PimIuCodeVersion -Value "$($unAp.version)") -ceq (ConvertTo-PimIuCodeVersion -Value "$($script:PimRunningVersion)")) }
            $unFw = Invoke-PimUpdaterForceWait -Cs $unCs
            if (-not $unFw.ok) { [void](Set-PimUpdateNowLastResult -GetState $unGet -SetState $unSet -Line "$($unFw.line)"); exit 0 }
        }
        # Mark FIRST, update second: at most ONE update per raisedAt, whatever happens next (a failed one is the nightly's to retry).
        if (-not (Set-PimUpdateNowHandled -GetState $unGet -SetState $unSet -Signal $unQ.signal -ForceStarting:([bool]$unQ.force))) { Restore-PimUpdaterForceQueue -Cs $unCs; Say 'update now: the start could not be recorded -- not started (the nightly run takes it)' 'Yellow'; exit 0 }
        Say $unQ.line 'Cyan'
        Say $unAd.line 'Cyan'
        if (-not $unQ.imageOnly -or $unQ.force) { [void](Write-PimUpdaterOrderAudit -Signal $unQ.signal -Outcome 'started') }
        $script:PimUpdateNowSignal = $unQ.signal
    }
} else {
    Say "execution: $($unKind.kind) -- $($unKind.reason)" 'DarkGray'
    if ($unKind.kind -eq 'nightly' -and (Get-PimUpdateNowOtherRunning -Executions $unExecs -OwnExecution $unOwnExec) -eq $true) {
        # Never two updater executions at once: the one running is an update-now update (or a hand-started one) -- it IS
        # tonight's update. Unreadable executions do not stop the nightly run (as before).
        # ONE-NIGHT-RUN-1: runs that see each other never all stop. The one that started first goes on, the others stop.
        $unFirst = Get-PimUpdateNowFirstRunning -Executions $unExecs -OwnExecution $unOwnExec
        if (-not $unFirst -or $unFirst -ne $unOwnExec) {
            Say "nightly: another execution of the updater is running -- $(if ($unFirst) { "$unFirst started first and is" } else { 'which one started first cannot be read; the other one is' }) tonight's update; this one stops." 'Yellow'
            exit 0
        }
        Say 'nightly: another execution of the updater is running too -- this one started first and goes on; the other one stops.' 'DarkGray'
    }
    # The updater's OWN cron: an existing install gets its 15-minute cron here, on its next full run. SEC-PATCH-PIPELINE-1 pt 9:
    # ALWAYS the quarter-hour slot (the security check), whatever PIM_UPDATE_NOW says -- a daily-only or any other cron is
    # restored to the quarter cron on the install's nightly minute (Get-PimUpdateNowSelfCronPlan); off never goes back to daily.
    try {
        $unArm = { param($m, $p, $b) if ($null -ne $b) { Invoke-PimArm -Method $m -Path $p -Body $b } else { Invoke-PimArm -Method $m -Path $p } }
        $unCron = Invoke-PimUpdateNowSelfCronUpdate -SubscriptionId $sub -ResourceGroup $rg -JobName $selfJob -Arm $unArm -Enabled $unEnabled -ApiVersion $script:PimAcaApi
        Say $unCron.detail $(if (-not $unCron.ok) { 'Yellow' } elseif ($unCron.changed) { 'Cyan' } else { 'DarkGray' })
    } catch { Say "update now: the updater's cron was not checked: $($_.Exception.Message)" 'Yellow' }
}

# ---- BUILDPOOL-11G (framework rule 11g) -- A PRIVATE INSTALL'S BUILD POOL: S2, 0 instances between builds ----------------
# Only an install whose job carries PIM_ACR_AGENT_POOL (a private registry) has a pool: every other install makes no call
# here and its heartbeat carries no BuildPool. An older S1 pool is made again at S2 only while no run is queued or running;
# a pool left running with no build on is set back to 0. The state goes into UpdateState for the heartbeat (BuildPool).
# Never fails or stops the update.
# BUILDPOOL-11G-RECREATE: a pool the converge DELETES is never left un-made -- the recreate record goes to pim.Settings
# 'BuildPoolRecreate' BEFORE the delete, and a run that finds the pool missing makes it from that record. No store = no
# record (the converge then behaves as before).
$script:PimBuildPoolState = $null
$script:PimBuildPoolNone = -not "$($env:PIM_ACR_AGENT_POOL)".Trim()
$bpSeam = @{}
if (-not $script:PimBuildPoolNone) {
    $bpCs = $null; try { $bpCs = Get-PimUpdaterStoreCsHealed } catch { $bpCs = $null }
    if ("$bpCs".Trim() -and (Get-Command Set-PimSqlSetting -ErrorAction SilentlyContinue)) {
        $bpSeam = @{
            SaveIntent  = { param($o) Set-PimSqlSetting -ConnectionString $bpCs -Name 'BuildPoolRecreate' -ValueJson (ConvertTo-Json -InputObject $o -Depth 8 -Compress) }
            ReadIntent  = { Get-PimSqlSetting -ConnectionString $bpCs -Name 'BuildPoolRecreate' }
            ClearIntent = { Set-PimSqlSetting -ConnectionString $bpCs -Name 'BuildPoolRecreate' -ValueJson '' }
        }
    }
}
# SHARED-IMAGE-JOB-ADOPT-1: the shared image-update job raised the pool for its own build and sets it back itself -- left alone then
$bpShared = $false
if ($script:PimIuAdopt) { $bpShared = Test-PimIuPoolInUse -Job $script:PimIuJob }
if ($bpShared) { Say 'build pool: not checked -- the shared image update is using it' 'DarkGray' }
elseif (-not $script:PimBuildPoolNone) {
    try {
        $bpName = "$($env:PIM_ACR_AGENT_POOL)".Trim()
        $bpReg = $(if ($loginServer) { Split-PimImageReference -Image "$loginServer/x:y" } else { $null })
        if (-not $bpReg -or -not "$($bpReg.registryName)".Trim()) { Say "build pool '$bpName': not checked (this environment's registry is not known)" 'Yellow' }
        else {
            $bpCv = Invoke-PimAcrBuildPoolConverge -SubscriptionId $sub -ResourceGroup $rg -RegistryName "$($bpReg.registryName)" -PoolName $bpName @bpSeam
            $script:PimBuildPoolState = $bpCv.state
            Say $bpCv.line $(if (-not $bpCv.ok) { 'Yellow' } elseif ($bpCv.action -in 'recreated', 'scaled-down') { 'Cyan' } else { 'DarkGray' })
        }
    } catch { Say "build pool: not checked ($($_.Exception.Message)) -- the update continues" 'Yellow' }
}

# ---- 2-lic. LICENCE-PRODUCT-SIGNED (framework; backlog LICENCE-REQUIRE-PRODUCT-FLIP, 3.1.92) -- THE INSTALL'S CURRENT LICENCE --
# Every FULL run (nightly, hand-started, a quick slot turned into an update), BEFORE the manifest pull and BEFORE anything rolls:
# a Pro install whose held licence verifies but names no product in its signed part asks Invardia for its CURRENT licence --
# the existing licence request (POST /api/licence-requests with currentLicenceId + currentLicenceSha256 + the install key
# header; Invardia answers 'current' or auto-approves the re-issue, then /pull), no new route. A delivery is stored ONLY after
# Test-PimLicenceDelivery (SHA-256, signature, Pro, this tenant) AND a signed product AND Set-PimLicense's own verify -> store
# path; anything else leaves the held licence as it is. Nothing is asked when the held licence already names its product,
# when there is no licence / no install key (Community), or after a 503 / 429 in this execution. Never fails the update.
# The manifest pull below reads the licence from the store again, so it already sends the re-issued one.
# Invardia accepted (2026-12-12) that this format-only re-issue ignores 'licence.autoRequest', on 4 conditions: (1) only a
# verified held licence without a signed product; (2) the delivery's terms are UNCHANGED (tenant, edition, caps, expiry, every
# other payload field -- Compare-PimLicenceReissueTerms), else refused, the held licence kept and the changed fields said;
# (3) ONE audit row 'licence.reissue' whose reason is exactly 'format-only re-issue (product added)'; (4) no mail.
try {
    $lpCs = $null; try { $lpCs = Get-PimUpdaterStoreCsHealed } catch { $lpCs = $null }
    if ("$lpCs".Trim() -and -not $script:PimInvardiaBusy) {
        . (Join-Path $solRoot 'engine\_shared\PIM-License.ps1')   # always, never behind a guard (Test-PimLicenceLoadScope L6)
        if (-not (Get-Command Invoke-PimLicenceRequestCycle -ErrorAction SilentlyContinue)) { . (Join-Path $solRoot 'engine\_shared\PIM-LicenceRequest.ps1') }
        if (-not (Get-Command Resolve-PimInvardiaInstallKey -ErrorAction SilentlyContinue)) { . (Join-Path $solRoot 'engine\_shared\PIM-InvardiaUpdate.ps1') }
        $lpGet = { param($n) Get-PimSqlSetting -ConnectionString $lpCs -Name $n }
        $lpSet = { param($n, $v) Set-PimSqlSetting -ConnectionString $lpCs -Name $n -Value $v }
        $lpStore = { param($t) [void](Set-PimLicense -LicenseText $t -SetSetting $lpSet -RequireProduct) }
        $lpBase = ''; try { $lpBase = "$(& $lpGet 'LicenceRequestBaseUrl')".Trim() } catch { $lpBase = '' }
        $lpVer = ''; try { $lpVer = "$(Get-Content -LiteralPath (Join-Path $solRoot 'VERSION') -Raw -ErrorAction Stop)".Trim() } catch { $lpVer = '' }
        if (-not $lpVer) { $lpVer = "$($script:PimRunningVersion)" }; if (-not $lpVer) { $lpVer = '0.0.0' }
        $lpR = Invoke-PimLicenceRequestCycle -Http { param($m, $u, $b, $h) Invoke-PimLicenceHttp -Method $m -Url $u -Body $b -Headers $h } `
                   -GetSetting $lpGet -SetSetting $lpSet -StoreLicence $lpStore -Version $lpVer -TenantId "$($global:PIM_TenantId)" `
                   -Enabled $true -BaseUrl $lpBase -Retry ([bool]$script:PimInvardiaRetryOn) -CurrentPull `
                   -Audit { param($a) Write-PimSqlAuditEvent -ConnectionString $lpCs -Actor "$(if ("$selfJob".Trim()) { $selfJob } else { 'updater' })" -ActorSource 'update' -Action "$($a.action)" -Target "$($a.target)" -After $a -Result "$($a.result)" }
        if ("$($lpR.action)" -ne 'none' -or -not $lpR.ok) { Say "licence: $($lpR.message)" $(if (-not $lpR.ok) { 'Yellow' } elseif ("$($lpR.state.status)" -eq 'Installed') { 'Cyan' } else { 'DarkGray' }) }
    }
} catch { Say "licence: the current licence was not asked for ($((("$($_.Exception.Message)") -split "`n")[0])) -- the update continues" 'Yellow' }

# ---- OPEN-13 / framework 8.8 UPDATE-TRACK -- THIS RUN'S STAGES TO INVARDIA, LIKE A TRACKED INSTALL -------------------------
# A Pro install (it holds an install key) opens an update run at Invardia (POST /api/install/runs, the install key -- the same
# key as the uplink and the update pull) and reports check -> download -> verify -> build -> migrate -> apply -> health ->
# done | failed | rollback. 'check' starts HERE; the run is opened ONLY when the plan moves a version (Test-PimUpdateTrackDue); a run with nothing to do / ahead / held reports NOTHING. BEST
# EFFORT: a failed report stops the tracking with one line and never touches the update. PIM_UPDATE_TRACK=0 = off.
try {
    if (-not (Get-Command Resolve-PimInvardiaInstallKey -ErrorAction SilentlyContinue)) {
        . (Join-Path $solRoot 'engine\_shared\PIM-LicenceRequest.ps1')
        . (Join-Path $solRoot 'engine\_shared\PIM-InvardiaUpdate.ps1')
    }
    Start-PimUpdaterTrack
} catch { $script:PimUpdTrack = $null; Say "update track: not started ($((("$($_.Exception.Message)") -split "`n")[0])) -- the update continues" 'DarkGray' }

# UPDATE-NOW-FORCE-1 (Invardia 2026-11-30 boundary): PIM_UPDATE_HOLD is PIM's own / staff hold, not the customer's switch -- a
# force from the owner goes past it (the report names it: UpdatePending.force.overriddenHold).
if ("$($env:PIM_UPDATE_HOLD)".Trim() -eq '1' -and $script:PimUpdateForce) {
    Say "PIM_UPDATE_HOLD=1 -- overridden by a FORCED update ($(if ($script:PimUpdateForce.reason) { "the owner: $($script:PimUpdateForce.reason)" } else { 'the owner' })); the ring channel is consulted." 'Yellow'
}
# 2-ds: this run goes on (held or not): the environment settings go into the store now, before anything is reported or rolled
Initialize-PimUpdaterNewStores
Invoke-PimUpdaterSettingsCopy
# SEC-LANE-HOLD-1 (framework SEC-LANE-1 v2, owner-approved: "the security update is its OWN channel ... it never waits for,
# rides with or is held by a feature release ..."): the hold stops FEATURE / CODE releases only. A held Pro environment looks at
# the ring's head this run already read (RING-AUTHORITY-1, $script:PimRingAuth -- no new call): when it names an image-only
# patch of the RUNNING version (Get-PimHeldSecurityPatchDecision -> Test-PimUpdateNowImageOnly), the run goes on to the
# Invardia branch with -SecurityOnly (only that patch is taken, on the image-only path). Anything else, or a head that could
# not be read, = the frozen branch exactly as before (fail safe).
$script:PimHeldSecPatch = $null
$updFrozen = ("$($env:PIM_UPDATE_HOLD)".Trim() -eq '1' -and -not $script:PimUpdateForce)
if ($updFrozen) {
    $hsHead = ''; $hsPatch = ''; $hsRead = $false
    try {
        $hsRa = $script:PimRingAuth
        if ($updSource -eq 'invardia' -and $hsRa -and -not ($hsRa.refused -or $hsRa.malformed -or $hsRa.busy) -and -not $script:PimInvardiaBusy -and
            $hsRa.head -and [int]$hsRa.head.status -eq 200) {
            $hsH = ConvertFrom-PimUpdateNowHead -Body $hsRa.head.body
            if ($hsH.ok) { $hsRead = $true; $hsHead = "$($hsH.version)"; if ($hsH.imagePatch) { $hsPatch = "$($hsH.imagePatch.version)" } }
        } elseif ($updSource -eq 'invardia-community' -and $unKind.kind -eq 'quick' -and $unQ -and $unQ.heldSecurityPatch -and $unQ.signal) {
            # Community: no ring-authority read; the 15-minute check's own /head answer of THIS run names the patch it let through
            $hsRead = $true; $hsHead = "$($unQ.signal.version)"
        }
    } catch { $hsRead = $false }
    $script:PimHeldSecPatch = Get-PimHeldSecurityPatchDecision -Hold $true -RunningVersion "$($script:PimRunningVersion)" -HeadVersion $hsHead -PatchVersion $hsPatch -HeadRead $hsRead
    if ($script:PimHeldSecPatch.apply) { Say "$($script:PimHeldSecPatch.line)" 'Yellow'; $updFrozen = $false }
    else { Say "$($script:PimHeldSecPatch.line)" 'DarkGray' }
}
# review A 3.1.91: an unsupported (refused) update source is refused ALSO on a held environment -- the source refusal below wins
# over the frozen branch, so a held install with no ring and an old storage source never falls through to its install pin and
# plans a 'roll' (the frozen branch clears that pin only for a ring-managed or Invardia-sourced environment).
if ($updFrozen -and $srcMode.refused) { Say 'PIM_UPDATE_HOLD=1 -- this environment is held, and its update source is refused (below).' 'Yellow'; $updFrozen = $false }
# the chain below: a forced update never takes the frozen branch, it goes on to the ring channel (the Invardia branch)
if ($updFrozen) {
    Say "PIM_UPDATE_HOLD=1 -- this environment is frozen; the ring channel is not consulted." 'Yellow'
    # §71.43 -- a held environment has NO approved version to show, and saying so is the point: the
    # Manager must not display the last version some earlier run happened to read as if it still applied.
    $script:PimRingApprovedReason = 'this environment is HELD (PIM_UPDATE_HOLD=1) -- the ring channel was not consulted'
    # 2026-10-09: a ring-managed environment never moves on PIM_UPDATE_TARGET_VERSION. The install writes that pin
    # (Invoke-PimDeployAll / Confirm-PimInstall -> Deploy-PimUpdateJob -TargetVersion = the installed tag) and every ring
    # branch below replaces it -- but a HELD ring environment used to fall through to that stale install pin and try to
    # roll to it (measured: two ring-2 environments still carry 2.4.531 from their install while running 2.4.537).
    if ($ring -or $updSource -in @('invardia', 'invardia-community')) {
        if ($targetVer) { Say "  PIM_UPDATE_TARGET_VERSION=$targetVer is ignored: a ring-managed environment moves only on its ring, and a held one not at all." 'DarkGray' }
        $targetVer = ''
    }
} elseif ($srcMode.refused) {
    # SEC-95: nothing is fetched and nothing moves. NEEDS ATTENTION, not a failure: PIM keeps running, the reason names the
    # one setting to change, and a Failed execution would only raise an alarm about the updater itself (which is fine).
    Say "  REFUSED: $($srcMode.reason)" 'Yellow'
    $script:PimRingApproved = ''; $script:PimRingApprovedReason = "update source refused: $($srcMode.reason)"
    Send-PimUpdateOutcome -Action 'none' -Outcome 'attention' -ErrorText "update source refused: $($srcMode.reason)"
    exit 0
} elseif ($updSource -in @('invardia', 'invardia-community')) {
    # COMMUNITY-INCLOUD-UPDATER (owner 2026-10-28): 'invardia-community' = the SAME path, the anonymous Community channel
    # (no licence, no install key), kind community, its own replay watermark. Everything after the pull is shared.
    $invCommunity = ($updSource -eq 'invardia-community')
    . (Join-Path $solRoot 'engine\_shared\PIM-LicenceRequest.ps1')   # Invoke-PimLicenceHttp (5.1 + 7, a non-2xx is a status)
    . (Join-Path $solRoot 'engine\_shared\PIM-InvardiaUpdate.ps1')
    $csInv = $null; try { $csInv = Get-PimSqlConnectionString } catch { $csInv = $null }
    if (-not "$csInv".Trim()) {
        try {
            $heal = Resolve-PimUpdaterStoreSettings -JobServer "$($global:PIM_SqlServer)" -JobDatabase "$($global:PIM_SqlDatabase)" `
                        -ManagerStore (Get-PimAcaStoreSettings -Resource $app) -ManagerApp $managerApp
            if ($heal.source -eq 'manager' -and "$($heal.server)".Trim()) {
                Set-Variable -Name 'PIM_SqlServer' -Scope Global -Value "$($heal.server)"
                if ("$($heal.database)".Trim()) { Set-Variable -Name 'PIM_SqlDatabase' -Scope Global -Value "$($heal.database)" }
                try { $csInv = Get-PimSqlConnectionString } catch { $csInv = $null }
            }
        } catch { }
    }
    if (-not "$csInv".Trim()) {
        Say 'Invardia updates: no store -- the licence and the install key live in it. Nothing rolled.' 'Red'
        $script:PimRingApprovedReason = 'Invardia updates: the store could not be reached (licence + install key)'
        Send-PimUpdateOutcome -Action 'none' -Outcome 'failed' -ErrorText 'Invardia updates: no store for the licence and install key'
        exit 1
    }
    # 2026-10-16 (internal, 2.4.639 roll): one licence READ failed and was reported as "no licence is installed" -- the
    # catch hid the real error, and the next run read it fine. A failed read is retried once and, if it still fails, SAID
    # (the Pro pull then stops as before, but the log names the store error, never a missing licence).
    $licText = ''; $invKey = ''; $invId = ''
    if (-not $invCommunity) {   # the Community channel is anonymous: no licence, no install key
        $licRaw = $null; $licErr = ''
        foreach ($try in 1, 2) {
            try { $licRaw = Get-PimSqlSetting -ConnectionString $csInv -Name 'License'; $licErr = ''; break }
            catch { $licErr = (("$($_.Exception.Message)") -split "`n")[0]; if ($try -eq 1) { Start-Sleep -Seconds 5 } }
        }
        if ($licErr) { Say "Invardia: the licence could NOT be read from the store ($licErr) -- this is a store error, not a missing licence; the next run retries" 'Yellow' }
        $licText = ConvertTo-PimInvardiaLicenceText -Value $licRaw
        $invKey = Resolve-PimInvardiaInstallKey -GetSetting { param($n) Get-PimSqlSetting -ConnectionString $csInv -Name $n }
        # INV-S16: the install's lasting id, READ from the store (the updater never creates one); none = no header
        if (Get-Command Resolve-PimInvardiaInstallId -ErrorAction SilentlyContinue) { $invId = Resolve-PimInvardiaInstallId -GetSetting { param($n) Get-PimSqlSetting -ConnectionString $csInv -Name $n } }
    }
    $invBase = ''; try { $invBase = "$(Get-PimSqlSetting -ConnectionString $csInv -Name 'LicenceRequestBaseUrl')".Trim() } catch { }
    # 2026-10-09 -- the replay watermark is PER RING (PIM_UPDATE_INVARDIA_SEQ_R<ring>): Invardia numbers sequences per ring,
    # so one value for the environment refused the home ring's lower sequence forever after a ring move. The legacy single
    # value is honoured only with evidence of its ring (Resolve-PimInvardiaAppliedSequence has the migration rules).
    $seqRes = Resolve-PimInvardiaAppliedSequence -JobEnv ([Environment]::GetEnvironmentVariables()) -Ring $ring -Kind $(if ($invCommunity) { 'community' } else { 'code' })
    $script:PimInvardiaApplied = [int]$seqRes.applied
    Say "Invardia replay watermark: $($seqRes.reason)" $(if ($seqRes.source -eq 'unread') { 'Red' } else { 'DarkGray' })
    # UPDATE-LAST-NUMBER-UNREAD-1: not read is not "none yet" -- nothing is installed, and the run says what it could not read
    if ($seqRes.source -eq 'unread') {
        $script:PimRingApproved = ''; $script:PimRingApprovedReason = "$($seqRes.reason)"
        Invoke-PimUpdaterRingFreeSteps -Phase 'before-outcome'
        Send-PimUpdateOutcome -Action 'none' -Outcome 'failed' -ErrorText "$($seqRes.reason)"
        Invoke-PimUpdaterRingFreeSteps -Phase 'after-outcome'
        exit 1
    }
    # SHARED-IMAGE-JOB-ADOPT-1: "already built here" counts only while the image is still in the registry (the shared job cleans it up
    # too): gone = fetched and built again, never a roll to an image that is not there. The Manager running it = it is there.
    if ($script:PimIuAdopt -and $lastBuilt -and (ConvertTo-PimIuCodeVersion -Value $lastBuilt) -cne (ConvertTo-PimIuCodeVersion -Value "$($script:PimRunningVersion)")) {
        $lbNow = Resolve-PimLastBuiltVersion -LastBuiltVersion $lastBuilt -LoginServer $loginServer -Repository $imageRepo
        $lastBuiltGone = [bool](-not $lbNow.version); if ($lbNow.detail) { Say "registry: $($lbNow.detail)" 'Yellow' }
    }
    # The highest version this environment is known to have reached: a manifest below it is AHEAD (nothing fetched).
    $highestKnown = ''
    $hk = @(@("$($script:PimRunningVersion)", $lastBuilt, "$($env:PIM_UPDATE_LAST_GOOD)", "$($script:PimIuFloor)") | ForEach-Object { ConvertTo-PimUpdateVersion -Value $_ } | Where-Object { $_ } | Sort-Object -Descending)
    if ($hk.Count) { $highestKnown = "$($hk[0])" }
    $allowMajor = ("$($env:PIM_UPDATE_ALLOW_MAJOR)".Trim() -eq '1')   # PUB-8: the owner's planned major, for one run
    # UPDATE-WAY-BACK-1: busy, not usable or refused: each of them ends the run below, so the page is looked at first
    if (-not $invCommunity -and $script:PimRingAuth -and ($script:PimRingAuth.malformed -or $script:PimRingAuth.refused -or $script:PimRingAuth.busy -or $script:PimInvardiaBusy) -and "$invKey".Trim()) {
        $raDown = Stop-PimUpdaterNoAnswer -Why "$($script:PimRingAuth.line)"
        if ($raDown) {
            $script:PimRingApproved = ''; $script:PimRingApprovedReason = "Invardia: $($script:PimRingAuth.line)"
            Invoke-PimUpdaterRingFreeSteps -Phase 'before-outcome'
            Send-PimUpdateOutcome -Action 'none' -Outcome 'failed' -ErrorText "Invardia: $($script:PimRingAuth.line) -- $raDown"
            Invoke-PimUpdaterRingFreeSteps -Phase 'after-outcome'
            exit 1
        }
    }
    # RING-AUTHORITY-1 4(c): a MALFORMED head answer (a 200 without a usable ring) changes nothing this run -- no update, no
    # fallback to the own ring -- and is said once in the run record (attention, exit 0); the next run asks again.
    if (-not $invCommunity -and $script:PimRingAuth -and $script:PimRingAuth.malformed -and "$invKey".Trim()) {
        $raWhy = "$($script:PimRingAuth.line)"
        Say "Invardia: $raWhy" 'Yellow'
        $script:PimRingApproved = ''; $script:PimRingApprovedReason = "Invardia: $raWhy"
        Invoke-PimUpdaterRingFreeSteps -Phase 'before-outcome'   # 4(c): the per-run steps that need no ring still run
        Send-PimUpdateOutcome -Action 'none' -Outcome 'attention' -ErrorText "Invardia: $raWhy"
        Invoke-PimUpdaterRingFreeSteps -Phase 'after-outcome'
        exit 0
    }
    # RING-AUTHORITY-1 4(c) (framework changed 2026-12-06: "the updater reports state 'waiting'"; UPDATE-RETRY-AFTER-1): a check
    # that met a 503 / 429 (after its waits) ENDS -- no own ring, no pull, no further Invardia call -- and is WAITING, not failed:
    # Invardia answered "busy / slow down", nothing is wrong at the install (a Failed execution would raise an alarm and the
    # run alerts). Exit 0, telemetry 'skipped'; the next scheduled run asks again.
    if (-not $invCommunity -and $script:PimRingAuth -and -not $script:PimRingAuth.refused -and ($script:PimRingAuth.busy -or $script:PimInvardiaBusy) -and "$invKey".Trim()) {
        $raWhy = "$($script:PimRingAuth.line)"
        Say "Invardia: $raWhy" 'DarkGray'
        $script:PimRingApproved = ''; $script:PimRingApprovedReason = "Invardia: $raWhy"
        Invoke-PimUpdaterRingFreeSteps -Phase 'before-outcome'   # 4(c): the per-run steps that need no ring (no Invardia call) still run
        Send-PimUpdateOutcome -Action 'none' -Outcome 'waiting' -ErrorText "Invardia: $raWhy" -TelemetryOutcome 'skipped'
        Invoke-PimUpdaterRingFreeSteps -Phase 'after-outcome'
        exit 0
    }
    # RING-AUTHORITY-1: a refused head check (401 / 403 / 404) pulls nothing -- never a fallback to the own ring = FAILED as before.
    if (-not $invCommunity -and $script:PimRingAuth -and ($script:PimRingAuth.refused -or $script:PimRingAuth.busy -or $script:PimInvardiaBusy) -and "$invKey".Trim()) {
        $raWhy = "$($script:PimRingAuth.line)"
        Say "Invardia: $raWhy" 'Red'
        $script:PimRingApproved = ''; $script:PimRingApprovedReason = "Invardia: $raWhy"
        Invoke-PimUpdaterRingFreeSteps -Phase 'before-outcome'   # 4(c): the per-run steps that need no ring (no Invardia call) still run
        Send-PimUpdateOutcome -Action 'none' -Outcome 'failed' -ErrorText "Invardia: $raWhy"
        Invoke-PimUpdaterRingFreeSteps -Phase 'after-outcome'
        exit 1
    }
    # SEC-LANE-OFFER-1: updates off is said, so Invardia offers the newest security release, not only the ring's newest. Not read = not said;
    # this never stops the run (the gate below judges the switch by itself)
    $invOff = Test-PimUpdaterTellsUpdatesOff

    if ($invCommunity) {
        $t = Get-PimInvardiaCommunityTarget -BaseUrl $invBase -AppliedSequence $script:PimInvardiaApplied `
                -RunningVersion "$($script:PimRunningVersion)" -LastBuiltVersion $(if ($lastBuiltGone) { '' } else { $lastBuilt }) -Ring $ring `
                -HighestKnownVersion $highestKnown -AllowMajor:$allowMajor `
                -Retry ([bool]$script:PimInvardiaRetryOn) -PatchRunningVersion "$($script:PimRunningVersion)" `
                -FetchWhen { param($fv, $fm) Test-PimUpdaterFetch -Version "$fv" -Verified $fm } `
                -FeatureUpdatesOff $invOff `
                -SecurityOnly:([bool]($script:PimHeldSecPatch -and $script:PimHeldSecPatch.apply))   # SEC-LANE-HOLD-1: held = the image-only patch only
    } else {
    # RING-AUTHORITY-1: $ring is the EFFECTIVE ring (the ring /head named; PIM_UPDATE_RING only on the fallbacks) -- the pull asks
    # for exactly that ring and the signed manifest must name it. UPDATE-RETRY-AFTER-1: the nightly run's pull + archive wait.
    $t = Get-PimInvardiaUpdateTarget -Http { param($m, $u, $b, $h) Invoke-PimLicenceHttp -Method $m -Url $u -Body $b -Headers $h } `
            -InstallKey $invKey -InstallId $invId -LicenceText $licText -BaseUrl $invBase -AppliedSequence $script:PimInvardiaApplied `
            -RunningVersion "$($script:PimRunningVersion)" -LastBuiltVersion $(if ($lastBuiltGone) { '' } else { $lastBuilt }) -Ring $ring `
            -UnprovenLegacySequence ([int]$seqRes.unprovenLegacy) -HighestKnownVersion $highestKnown `
            -AllowMajor:$allowMajor `
            -Retry ([bool]$script:PimInvardiaRetryOn) -PatchRunningVersion "$($script:PimRunningVersion)" `
            -FetchWhen { param($fv, $fm) Test-PimUpdaterFetch -Version "$fv" -Verified $fm } `
            -FeatureUpdatesOff $invOff `
            -SecurityOnly:([bool]($script:PimHeldSecPatch -and $script:PimHeldSecPatch.apply))   # SEC-LANE-HOLD-1: held = the image-only patch only
    }
    # IMAGE-PATCH-FOR-RUNNING-CODE-1: -PatchRunningVersion = the running image's version; a target with imagePatch is the verified
    # image-only <running>.N Invardia offered beside the ring's answer -- it rolls on the image-only path below
    # (Get-PimImageOnlyUpdateDecision: no schema step), its sequence is the running version's own (the watermark stays).
    Say "Invardia: $($t.reason)" $(if ($t.ok) { 'DarkGray' } elseif ($t.attention -or $t.noKey) { 'Yellow' } else { 'Red' })
    # IPRC-HEAD-FAST-1: a quick slot let through by /head's imagePatch rolls ONLY the verified image-only patch of the running
    # code -- anything else the pull chose (the ring's code release, a hold, ahead, a failed pull) moves NOTHING here; the
    # nightly run decides it. The patch itself goes on below on the image-only path (Get-PimImageOnlyUpdateDecision).
    if ($script:PimUpdateNowPatchOnly -and -not ($t.ok -and $t.imagePatch -and (Test-PimUpdateNowImageOnly -Running "$($script:PimRunningVersion)" -Target "$($t.version)"))) {
        Say "update now: the 15-minute slot was for the image-only patch $($script:PimUpdateNowPatchOnly.version) of the running $($script:PimRunningVersion), but the pull chose '$($t.version)' ($($t.reason)) -- nothing moved (a code release is never taken by the 15-minute check; the nightly run decides)" 'Yellow'
        exit 0
    }
    $script:PimRingApproved = "$($t.version)"; $script:PimRingApprovedReason = "Invardia: $($t.reason)"
    $script:PimInvardiaAhead = [bool]$t.ahead
    # UPDATE-WAY-BACK-1: without Invardia's answer it is not known whether the version before was taken back. Every exit below looks at the page first
    if ($t.noKey -or $t.attention -or -not $t.ok) {
        $wbText = Stop-PimUpdaterNoAnswer -Why "$($t.reason)"
        if ($wbText) { Send-PimUpdateOutcome -Action 'none' -Outcome 'failed' -ErrorText "Invardia: $($t.reason) -- $wbText"; exit 1 }
    }
    if ($t.noKey) {
        # 🔒 100.69 -- NO INSTALL KEY YET IS WAITING, NOT FAILED (a trial environment, 2026-10-11: a run ~5 min after install, before
        # the tick's install-key job claimed the key, exited 1 -> execution Failed + failure telemetry, and nothing was wrong).
        # Exit 0, no failure telemetry ('skipped'); the next scheduled run proceeds. A day after install with still no key,
        # or a claim Invardia refused, IS a problem: 'attention' (a warning naming Settings > Licence) -- still exit 0, still
        # never a failed record at Invardia (it is not a product failure, and a Failed execution would raise an alarm).
        $prevState = $null; try { $prevState = Read-PimUpdateState -ConnectionString $csInv } catch { $prevState = $null }
        $claimState = $null; try { $claimState = Get-PimSqlSetting -ConnectionString $csInv -Name 'InstallKeyClaimState' } catch { $claimState = $null }
        $installedUtc = ''; try { if ($app -and $app.systemData) { $installedUtc = "$($app.systemData.createdAt)" } } catch { $installedUtc = '' }
        $nk = Get-PimInvardiaNoKeyOutcome -InstalledUtc $installedUtc -PreviousState $prevState -ClaimState $claimState
        Say "Invardia: $($nk.reason)" $(if ($nk.outcome -eq 'waiting') { 'DarkGray' } else { 'Yellow' })
        $script:PimRingApprovedReason = "Invardia: $($nk.reason)"
        Send-PimUpdateOutcome -Action 'none' -Outcome $nk.outcome -ErrorText "Invardia: $($nk.reason)" -TelemetryOutcome 'skipped' -WaitingSinceUtc "$($nk.waitingSinceUtc)"
        exit 0
    }
    if ($t.attention) {
        # 🔒 NEEDS ATTENTION, not a failure: nothing moved, PIM keeps running, and the reason names the one setting to
        # change. Exit 0 -- an operator decision is not a broken updater (a Failed execution would also count toward the
        # watchdog's "restore the last-known-good updater image", which cannot fix a watermark).
        Send-PimUpdateOutcome -Action 'none' -Outcome 'attention' -ErrorText "Invardia: $($t.reason)"
        exit 0
    }
    if (-not $t.ok) {
        # 🔒 Refused or failed = NOTHING moves, and the run is FAILED so the fleet view shows it (never a quiet night).
        Send-PimUpdateOutcome -Action 'none' -Outcome 'failed' -ErrorText "Invardia: $($t.reason)"
        exit 1
    }
    # PIM 100.158 / framework 12.11e CR3: record the wave this environment was SERVED (from the signed manifest) -- or that it
    # was served outside any wave -- so the heartbeat can say it (pim.Settings 'ReleaseWave'). Only after a VERIFIED answer;
    # a write that fails is a plain note, never a failed update.
    if ($t.served) {
        try {
            . (Join-Path $solRoot 'engine\_shared\PIM-ReleaseControl.ps1')
            $waveRec = ConvertTo-PimReleaseWaveRecord -Wave "$($t.wave)" -Version "$($t.manifestVersion)" -Ring $ring -NowUtc ([datetime]::UtcNow)
            Set-PimSqlSetting -ConnectionString $csInv -Name 'ReleaseWave' -ValueJson ($waveRec | ConvertTo-Json -Depth 4 -Compress)
            if ($waveRec.wave) { Say "Invardia: served as wave '$($waveRec.wave.name)' ($($waveRec.wave.version), ring $($waveRec.wave.ring))" 'Cyan' }
        } catch { Say "  release wave not recorded: $($_.Exception.Message)" 'Yellow' }
    }
    # UPDATE-WAY-BACK-1: every answer is kept as it was signed: the way back to it when a later version stops working
    if (@($t['signed']).Count) {
        try {
            $ksV = Add-PimSignedReleaseKept -Stored (Get-PimSqlSettingRaw -ConnectionString $csInv -Name (Get-PimSignedReleasesKeptSetting)) -Signed @($t['signed']) -Kind $(if ($invCommunity) { 'community' } else { 'code' }) -Ring ([int]"$ring")
            if ($ksV) { Set-PimSqlSetting -ConnectionString $csInv -Name (Get-PimSignedReleasesKeptSetting) -ValueJson $ksV }
        } catch { Say "  what Invardia signed for this installation was not kept ($((("$($_.Exception.Message)") -split "`n")[0])) -- the next run keeps it" 'Yellow' }
    }
    $targetVer = "$($t.version)"
    if ($t['nothingWhileOff']) {
        # SEC-LANE-OFFER-2: updates are off and no security release waits. The target is the version that runs, so everything after this goes on
        # as on a night with nothing new; the record says that updates are off, and names no version as waiting.
        $lastBuilt = $targetVer; $lastBuiltGone = $false
        $script:PimUpdatesSwitch = @{ stop = $true; reason = 'off'; begun = $false; line = "$($t.reason)"; text = "$($t.reason)"; repeat = $false }
    }
    $script:PimInvardiaContext = "$($t.contextPath)"; $script:PimInvardiaSequence = [int]$t.sequence
    $script:PimInvardiaManifest = $t.manifest   # COMMUNITY-IMAGE-PATCH-1 (b): Pro and Community alike -> Get-PimImageOnlyUpdateDecision -Manifest
    # ROLLBACK-MARKER-1 (ROLLBACK-MARK-1): a lower version goes past the never-downgrade check below ONLY when the SIGNED
    # manifest taken carries "rollback": true (and a higher sequence than the one applied) -- a higher sequence alone never does.
    $script:PimInvardiaRollbackMarked = [bool](Test-PimInvardiaSignedRollback -Manifest $t.manifest -Sequence ([int]$t.sequence) -AppliedSequence ([int]$script:PimInvardiaApplied))
    # The plan builds only when it has a source; the Invardia archive IS the source (already verified + re-packed above).
    if ($targetVer) { $srcUrlTpl = 'invardia://pim-manager-src-{version}' }
} elseif ($ring -and -not $srcUrlTpl) {
    # 🔴 2026-09-13 -- A RING WITH NO SOURCE USED TO BE SKIPPED IN SILENCE, AND THE PIN WON. The ring
    # branch below needed the source template to find its ring release, so `$ring -and $srcUrlTpl` was false
    # and the run carried on to the pin as if no ring existed: an environment the operator had put on
    # ring 2 would take whatever its pin said, with nothing in the log to say the ring was ignored.
    # 🔒 A ring-managed environment moves ONLY when its ring says so. No readable ring => no move, and a
    # FAILED outcome, so the fleet view shows it rather than a quiet night.
    Say "PIM_UPDATE_RING=$ring is set but PIM_UPDATE_SOURCE_URL is NOT -- the signed release of this ring cannot be read." 'Red'
    Say '  REFUSING to roll: a ring-managed environment moves only when its ring approves a version, never on its pin.' 'Red'
    Say '  Fix: re-run tools/setup/Deploy-PimUpdateJob.ps1 (it writes the source with the ring), or set PIM_UPDATE_SOURCE_URL.' 'Red'
    $script:PimRingApprovedReason = 'this environment has a ring but no update source, so the signed release of its ring cannot be read'
    Send-PimUpdateOutcome -Action 'none' -Outcome 'failed' -ErrorText "PIM_UPDATE_RING=$ring without PIM_UPDATE_SOURCE_URL -- ring not readable, nothing rolled"
    exit 1
}
# UPDATE-SIGNED-ONLY-1: the unsigned storage-container ring channel (channel.json beside pim-src archives) was removed here --
# PIM_UPDATE_SOURCE=pim-src / blob is REFUSED above (Resolve-PimUpdateSourceMode), before anything is fetched.

$plan = Get-PimUpdateSourcePlan -TargetVersion $targetVer -SourceUrlTemplate $srcUrlTpl `
                                -LastBuiltVersion $(if ($lastBuiltGone) { '' } else { $lastBuilt }) -LoginServer $loginServer -Repository $imageRepo
# ---- UPDATES-SWITCH-WORKS-1 -- THE ONE PLACE EVERY PATH PASSES BEFORE A VERSION MOVES -------------------------------------------
# Nightly, a hand-started run, update now, a window, a retry, the follow-up run, Community and Pro all come here with their plan. Stopped
# = the target becomes the version that already runs: the rest of the run goes on exactly as on a night with nothing new (checks, setup
# facts, the converge steps, the registry clean-up, the jobs of an update already rolled), and nothing of the new version is built,
# applied to the database, rolled or counted as applied. An update whose database step had already started is finished instead.
if ($plan.action -ne 'none') {
    # UPDATES-SWITCH-SECURITY-1: the lane only from THIS run's verified signed manifest, and only when it is for the planned version
    $swGate = Get-PimUpdaterSwitchVerdict -Version "$($plan.version)" -Rollback ([bool]$script:PimInvardiaRollbackMarked) `
                  -Lane (Get-PimUpdateManifestLane -Verified $script:PimInvardiaManifest -Version "$($plan.version)") -SignedRollback ([bool]$script:PimInvardiaRollbackMarked)
    # UPDATE-1.6 (g): a security release is written down BEFORE it goes on, so its signed step back passes the same switch later. It
    # counts only while that version runs; the last five are kept, so a later one that fails its health check does not erase the one that
    # still runs. A write that fails is said; a run that has the release still to roll writes it again
    if (-not $swGate.stop -and (Get-PimUpdateManifestLane -Verified $script:PimInvardiaManifest -Version "$($plan.version)") -ieq (Get-PimUpdateSecurityLane)) {
        try { Set-PimSqlSetting -ConnectionString (Get-PimUpdaterStoreCsHealed) -Name (Get-PimSecurityTakenSetting) -ValueJson (Add-PimSecurityTakenVersion -Stored (Get-PimSqlSettingRaw -ConnectionString (Get-PimUpdaterStoreCsHealed) -Name (Get-PimSecurityTakenSetting)) -Version "$($plan.version)" -Sequence ([int]$script:PimInvardiaSequence)) }
        catch { Say "  that $($plan.version) is a security release could not be written down ($((("$($_.Exception.Message)") -split "`n")[0])) -- its signed step back would stop at a switched-off updates switch until it is" 'Yellow' }
    }
    if ("$($swGate.line)".Trim() -and -not $swGate.stop -and -not $swGate.begun) { Say $swGate.line 'Cyan' }
    if ($swGate.begun) { Say $swGate.line 'Cyan' }
    $script:PimUpdateBegunOwn = [bool](-not $swGate.stop -or ($script:PimUpdateBegun -and (Get-PimUpdateCodeVersion $script:PimUpdateBegun) -eq (Get-PimUpdateCodeVersion "$($script:PimRunningVersion)")))
    if ($swGate.stop) {
        Say $swGate.line 'Yellow'
        # not readable two recorded runs in a row = it needs a look; the first time is only said
        $swGate['repeat'] = $false
        if ($swGate.reason -eq 'unreadable') { try { $swPrev = Read-PimUpdateState -ConnectionString (Get-PimUpdaterStoreCsHealed); $swGate['repeat'] = ("$(Get-PimUpdateStateField -Object $swPrev -Key 'updatesOff')" -eq 'unreadable') } catch { $swGate['repeat'] = $false } }
        $script:PimUpdatesSwitch = $swGate
        $script:PimRingApproved = "$($plan.version)"; $script:PimRingApprovedReason = $swGate.text
        $script:PimInvardiaSequence = 0; $script:PimInvardiaContext = ''; $script:PimInvardiaManifest = $null; $script:PimInvardiaRollbackMarked = $false; $script:PimInvardiaAhead = $false
        $swRun = Get-PimUpdateCodeVersion "$($script:PimRunningVersion)"
        $lastBuilt = $swRun; $lastBuiltGone = $false
        $plan = if ($swRun) { Get-PimUpdateSourcePlan -TargetVersion "$($script:PimRunningVersion)" -SourceUrlTemplate $srcUrlTpl -LastBuiltVersion "$($script:PimRunningVersion)" -LoginServer $loginServer -Repository $imageRepo }
                else { @{ action = 'none'; version = ''; image = ''; reason = $swGate.text } }
    }
}
# UPDATE-WAY-BACK-1: the version that stopped working here is not taken again by itself (only a newer one, the same one released again, or
# a person who asks for it at this installation): the rest of the run goes on as on a night with nothing new
if ($plan.action -ne 'none') {
    $wbHold = Get-PimUpdaterBrokenHold -Version "$($plan.version)" -Sequence ([int]$script:PimInvardiaSequence)
    if ($wbHold.hold) {
        Say $wbHold.text 'Yellow'; $script:PimBrokenHold = $wbHold
        $script:PimInvardiaSequence = 0; $script:PimInvardiaContext = ''; $script:PimInvardiaManifest = $null; $script:PimInvardiaRollbackMarked = $false; $script:PimInvardiaAhead = $false
        $lastBuilt = Get-PimUpdateCodeVersion "$($script:PimRunningVersion)"; $lastBuiltGone = $false
        $plan = if ($lastBuilt) { Get-PimUpdateSourcePlan -TargetVersion "$($script:PimRunningVersion)" -SourceUrlTemplate $srcUrlTpl -LastBuiltVersion "$($script:PimRunningVersion)" -LoginServer $loginServer -Repository $imageRepo }
                else { @{ action = 'none'; version = ''; image = ''; reason = $wbHold.text } }
    }
}
# SHARED-IMAGE-JOB-ADOPT-1: the ring approves the code this install already runs, and the shared job put a newer Microsoft image
# under it -- the target is that running image (nothing built, nothing rolled back to the release's own image; a job left on
# another image is moved to it). Get-PimIuKeepImage ('' = the plan stands). While the shared job is between its swap and its proof
# the images are its own to move or put back: this run then leaves them (the next nightly run converges).
if ($script:PimIuAdopt -and $plan.action -ne 'none') {
    $script:PimIuKeep = Get-PimIuKeepImage -ManagerImage $script:PimIuManagerImage -RunningCode "$($script:PimRunningVersion)" -TargetVersion "$($plan.version)" -TargetImage "$($plan.image)"
    if ($script:PimIuKeep) {
        $script:PimIuKeepVersion = ConvertTo-PimIuCodeVersion -Value "$($script:PimRunningVersion)"
        $plan.action = $(if (Test-PimIuMidSwap -Job $script:PimIuJob) { 'none' } else { 'roll' }); $plan.image = $script:PimIuKeep
        $plan.reason = "$($plan.version) already runs here, on a newer Microsoft image -- kept$(if ($plan.action -eq 'none') { '; the shared image update is still proving it' })"
        $script:PimIuMidProofHold = ($plan.action -eq 'none')
    }
}

# UPDATE-WAY-BACK-1: the version that runs worked here and does not any more -- the version before it comes back, page and jobs
# Invardia's own signed step back goes first, also past a security release: the plan is that version already
$wbSigned = ($script:PimInvardiaRollbackMarked -and $plan.action -ne 'none' -and (Get-PimUpdateCodeVersion "$($plan.version)") -ne (Get-PimUpdateCodeVersion "$($script:PimRunningVersion)"))
if ($wbSigned) {
    Say "Invardia's signed step back: $($script:PimRunningVersion) -> $($plan.version)" 'Yellow'
    try { Write-PimSqlAuditEvent -ConnectionString "$(Get-PimUpdaterStoreCsHealed)" -Actor 'Invardia' -ActorSource 'update' -Action 'update.way-back' -Target "version $($script:PimRunningVersion)" -After @{ title = "Invardia decided to go back from version $($script:PimRunningVersion) to $($plan.version)"; decidedBy = 'Invardia'; signed = $true; sequence = [int]$script:PimInvardiaSequence } -Result 'ok' }
    catch { Say "  the step back could not be written in the history: $((("$($_.Exception.Message)") -split "`n")[0])" 'Yellow' }
}
$wbLook = $(if ($script:PimIuMidProofHold -or $wbSigned) { $null } else { Get-PimUpdaterBrokenLook -PlanVersion "$($plan.version)" })
if ($wbLook) {
    Say "PIM Manager $($script:PimRunningVersion) worked here and does not any more: $($wbLook.why)" 'Red'
    $wbSeq = $(if ("$($plan.version)" -ceq "$($script:PimRunningVersion)" -and [int]$script:PimInvardiaSequence -gt [int]$script:PimInvardiaApplied) { [int]$script:PimInvardiaSequence } else { [int]$script:PimInvardiaApplied })
    # held, or updates switched off: nothing moves by itself, it is only said, with how to go back
    $wbHeld = ("$($env:PIM_UPDATE_HOLD)".Trim() -eq '1'); $wbSw = Get-PimUpdaterSwitchState
    if (-not $script:PimUpdateForce -and ($wbHeld -or -not $wbSw.read -or @($wbSw.off).Count)) {
        $wbN = Get-PimAcaPreviousImageTags; $wbV = "$((Split-PimImageReference -Image "$(Get-PimIuTagValue -Tags $app.tags -Name $wbN.image)").tag)".Trim(); $wbTo = $(if ($wbV) { "version $wbV" } else { 'the version before' })
        $wbWhy = $(if ($wbHeld) { 'this installation is held, so no version is changed by itself' } elseif ($wbSw.read) { 'updates are switched off at this installation, so no version is changed by itself' } else { 'it could not be read whether updates are switched on here' })
        $wbDo = $(if ($wbHeld) { "To go back to ${wbTo} the hold has to go first, which Invardia does. The next update run then puts it back." }
                  else { "To go back to ${wbTo} updates have to be on (Settings > Features & edition > Feature customization). The next nightly update then puts it back." })
        $wbText = Stop-PimUpdaterNoWayBack -Version $wbV -Why "$($wbWhy). $($wbDo.TrimEnd('.'))" -Retry (-not $wbHeld -and -not $wbSw.read) -Sequence $wbSeq
        Send-PimUpdateOutcome -Action 'none' -Outcome 'failed' -ErrorText $wbText
        exit 1
    }
    $wb = Resolve-PimUpdaterWayBack -Look $wbLook
    # written down BEFORE anything moves: else the broken version would be taken again the next time
    if ($wb.plan -and -not (Save-PimUpdaterBroken -Set @{ version = "$($script:PimRunningVersion)"; sequence = $wbSeq; wentBackTo = "$($wb.version)"; why = "$($wbLook.why)"; retry = $true; triedUtc = [datetime]::UtcNow.ToString('o') })) {
        $wb.plan = $null; $wb.retry = $true; $wb.why = "it could not be written down that version $($script:PimRunningVersion) stopped working"
    }
    if (-not $wb.plan) {
        if ($wb.context) { Remove-Item -LiteralPath $wb.context -Force -ErrorAction SilentlyContinue }
        $wbText = Stop-PimUpdaterNoWayBack -Version "$($wb.version)" -Why "$($wb.why)" -Retry ([bool]$wb.retry) -Sequence $wbSeq
        Send-PimUpdateOutcome -Action 'none' -Outcome 'failed' -ToVersion "$($wb.version)" -ErrorText $wbText
        exit 1
    }
    # UPDATE-GOES-ON-1: an update that was left unfinished is over -- nothing goes forward again by itself from here
    $wbOpen = $(if ($script:PimOpenRunOwn) { $script:PimOpenRun } else { Read-PimUpdaterOpenRun })
    if ($wbOpen.version) { $wbOpen.memory = $null; [void](Save-PimUpdaterOpenRun -Record $wbOpen -Ended) }
    $script:PimOpenRunOwn = $false
    $plan = $wb.plan; $script:PimWayBack = @{ from = "$($script:PimRunningVersion)"; to = "$($wb.version)"; why = "$($wbLook.why)"; sequence = $wbSeq }
    # the applied sequence stays: an older manifest is still refused
    $script:PimInvardiaSequence = 0; $script:PimInvardiaContext = "$($wb.context)"; $script:PimInvardiaManifest = $null; $script:PimInvardiaRollbackMarked = $false; $script:PimInvardiaAhead = $false
    $script:PimBrokenHold = $null; $script:PimIuKeep = ''; $script:PimIuKeepVersion = ''
    if (-not $srcUrlTpl) { $srcUrlTpl = 'invardia://pim-manager-src-{version}' }
}

if ($plan.action -eq 'none') {
    Say "plan: $($plan.action) -- $($plan.reason)" 'DarkGray'
    # 🪤 NOT AN ERROR, AND NOT SILENCE EITHER. An environment whose ring has approved nothing new
    # is the NORMAL nightly outcome. Saying so is what makes a quiet log trustworthy.
    # ...but a run that LEFT the approved release unfinished because the shared image job is mid-proof did not find "nothing
    # approved": it is recorded 'waiting' (amber, with why), never none/ok -- the update is not done until the next run converges.
    if ($script:PimIuMidProofHold) { Say 'the approved release is not fully applied yet: the shared image update is still proving a newer Microsoft image under it, so this run leaves the images to it. The next run finishes the update.' 'Yellow' }
    else { Say 'no approved target for this ring. Nothing to do.' 'DarkGray' }
    # 🔑 A NO-OP IS A REPORT, NOT A NON-EVENT. "Nothing approved" and "this environment stopped
    # reporting" look identical from the fleet view unless the quiet nights are recorded too --
    # and telling them apart is most of "is THIS customer stuck".
    if (Get-Command Invoke-PimUpdaterSecUpdateRemoval -ErrorAction SilentlyContinue) { [void](Invoke-PimUpdaterSecUpdateRemoval) }          # 3.1.72 review R4: a leftover caj-pim-secupdate goes on the quiet exit too
    # SUPPORT-READ-DEPLOY-EXISTING-1 (3.1.93): the quiet exit picks up a support-read grant too (at most once an hour)
    if (Get-Command Invoke-PimUpdaterSupportQueryQuick -ErrorAction SilentlyContinue) { Invoke-PimUpdaterSupportQueryQuick -When 'nothing approved' }
    Invoke-PimUpdaterEngineSizeGuard -When 'nothing approved'   # ENGINE-SIZE-1: this exit comes before the converge step
    if ($script:PimIuMidProofHold) {
        Send-PimUpdateOutcome -Action 'none' -Outcome 'waiting' -WaitReason 'image-proof' -TelemetryOutcome 'skipped' -ToVersion "$($plan.version)" -ErrorText 'the approved release waits for the shared image update to finish proving a newer Microsoft image; the next run finishes the update'
    } else { Send-PimUpdateOutcome -Action 'none' -Outcome 'ok' }
    Save-PimUpdaterRunningImages -MaxAgeMinutes 360   # SEC-LANE-1: re-read what runs at most every 6 h on a quiet install
    Save-PimUpdaterRevisions -MaxAgeMinutes 360       # SEC-PATCH-PIPELINE-1 pt 6: nothing old answers (at most every 6 h when quiet)
    exit 0
}

# ---- 0a. BUG-162 -- NEVER ROLL BACKWARD UNATTENDED -----------------------------------------------
# Checked BEFORE the build: building an older version is the same wasted 20 minutes as rolling to it,
# and the refusal must name the two versions while nothing has changed yet. The ring still decides
# WHETHER this environment moves (Sec.60, untouched above); this decides only that it never moves
# DOWN on its own. Only Invardia's signed rollback marker is a way back (UPDATER-DOWNGRADE-OVERRIDE-1: no setting on the job is).
$runningVer = if ($ref) { "$($ref.tag)" } else { '' }
# SHARED-IMAGE-JOB-ADOPT-1: the running code is not proven (an image by digest) -- measured against the highest code this install is
# known to have had; a newer release goes on, an older one never does
if (-not $runningVer -and "$($script:PimIuFloor)") { $runningVer = "$($script:PimIuFloor)"; Say "the code version of the running image is not proven -- the approved release is compared with $runningVer, the highest this install is known to have had" 'Yellow' }
$dg = Get-PimUpdateDowngradeDecision -TargetVersion "$($plan.version)" -RunningVersion $runningVer `
          -LastBuiltVersion $lastBuilt -LastGoodImage "$($env:PIM_UPDATE_LAST_GOOD)" -Ring $ring `
          -AllowDowngrade:([bool]($script:PimInvardiaRollbackMarked -or $script:PimWayBack -or $script:PimBrokenHold)) -UpdateJobName $selfJob
if ($dg.overridden -and -not $script:PimInvardiaRollbackMarked) { $dg.message = "on purpose on $($plan.version), not the highest version this installation had"; $dg.detail = $(if ($script:PimWayBack) { "$($script:PimWayBack.from) stopped working here." } else { "$($script:PimBrokenHold.text)" }) }
# §95.4 + ROLLBACK-MARKER-1: Invardia's rollback is a NEW, HIGHER, SIGNED sequence naming an older version AND carrying
# "rollback": true inside the signed bytes -- the owner's deliberate decision, so it may go down. A higher sequence without
# the mark (the ring's next release after a wave) stays put ('ahead'). Never on a first pull (nothing applied yet = no proof
# of what this environment had) and never on a replay (a lower sequence is refused before this point).
if ($dg.note) { Say "  $($dg.note)" 'DarkGray' }
# ---- 2026-10-09 -- AHEAD OF THE RING IS HEALTHY, NOT A FAILURE ------------------------------------------------------
# MEASURED (2026-10-09 03:00 UTC, two ring-2 environments the operator had rolled ahead through ring 1):
#     [update] REFUSING TO ROLL BACKWARD: ring 2 approves 2.4.535, but this environment is on 2.4.537
# -> outcome 'failed', exit 1, and the Manager's update badge turned red at customers. The environment was AHEAD on
# purpose. Owner's rule: green when running the latest approved version or newer; red only for a real failure.
# 🔒 BUG-162 is kept exactly: it never rolls backward unattended. The run records 'ahead', changes NOTHING -- no
# fetch, no build (this check sits BEFORE the build step and before the plan is announced), no roll -- and exits 0.
# An UNREADABLE target ('unknown' direction) is still refused and still a failure: that is not "ahead", it is unprovable.
$isAhead = [bool]$script:PimInvardiaAhead -or (-not $dg.allowed -and "$($dg.direction)" -eq 'backward')
if ($isAhead) {
    $aheadFrom = if ("$($dg.from)".Trim()) { "$($dg.from)".Trim() } else { $runningVer }
    $ringWord = if ($ring) { "ring $ring" } else { 'this environment''s pin' }
    Say "ahead of ring: $ringWord approves $($plan.version); this environment runs $aheadFrom (newer). Nothing to do." 'Green'
    Say '  It is NOT rolled back (an unattended update never goes backward), and nothing is fetched or built.' 'DarkGray'
    Say "  It takes the ring's next release once that is newer than $aheadFrom." 'DarkGray'
    # 100.40: no version moves, but the install defaults still converge (sizing, database, 2d) -- an environment kept ahead
    # of its ring used to exit before any of that ran, so it never got them.
    # SHARED-IMAGE-JOB-ADOPT-1: its steps write job definitions with the image they read: behind the mid-roll marker, and never while
    # the shared job proves a newer image (the next run does it)
    $iuHold = $null
    if ($script:PimIuAdopt) { $iuHold = Enter-PimUpdaterSharedImageRoll -ConvergeOnly }
    if ($iuHold -and -not $iuHold.go) { Say "  install defaults: not converged this run -- $($iuHold.reason)" 'Yellow' }
    else {
    Invoke-PimUpdaterConvergeStep -When 'ahead of the ring'   # ... which also runs the web identity trim (2h) on this exit
    }
    Send-PimUpdateOutcome -Action 'none' -Outcome 'ahead'
    Save-PimUpdaterRunningImages -MaxAgeMinutes 360   # SEC-LANE-1
    Save-PimUpdaterRevisions -MaxAgeMinutes 360       # SEC-PATCH-PIPELINE-1 pt 6
    exit 0
}
if (-not $dg.allowed) {
    Say $dg.message 'Red'
    Say "  $($dg.detail)" 'Red'
    Send-PimUpdateOutcome -Action 'none' -Outcome 'failed' -ToVersion "$($plan.version)" -ErrorText $dg.errorText
    exit 1
}
if ($dg.overridden) {
    Say $dg.message 'Yellow'
    Say "  $($dg.detail)" 'Yellow'
}
Say "plan: $($plan.action) -- $($plan.reason)" 'DarkGray'
# OPEN-13: the target is known. The run is opened at Invardia ONLY when this run moves a version (build / roll to a target
# that is not the running one); nothing to do / ahead / held / the same version reports NOTHING (Complete never opens). One
# exception: the running version's own database step, held up by a running job, is tried again now ($script:PimUpdateHeldStep).
if ($script:PimUpdTrack -and -not $script:PimUpdateHeldStep -and "$($plan.action)" -in @('build', 'roll')) {
    # ...also by the nightly run, which takes a held step the 15-minute checks gave up on: the last recorded run says so
    try { $hsRec = Read-PimUpdateState -ConnectionString (Get-PimUpdaterStoreCsHealed); $script:PimUpdateHeldStep = ("$(Get-PimUpdateStateField -Object $hsRec -Key 'outcome')" -eq 'waiting' -and "$(Get-PimUpdateStateField -Object $hsRec -Key 'action')" -eq 'schema') } catch { $script:PimUpdateHeldStep = $false }
}
if ($script:PimUpdTrack) { try { if (Test-PimUpdateTrackDue -PlanAction "$($plan.action)" -TargetVersion "$($plan.version)" -RunningVersion (Get-PimUpdTrackFromVersion) -HeldStep ([bool]$script:PimUpdateHeldStep)) { [void](Open-PimUpdateTrack -Track $script:PimUpdTrack -FromVersion (Get-PimUpdTrackFromVersion) -ToVersion "$($plan.version)") } } catch { } }

# ---- UPDATE-SUPERSEDED-1 (fix request 9cb7cdb1, 2026-12-08) ------------------------------------------------------------
# A build can wait a long time (90 min on a private agent pool). If another run (the scheduled one) moves the Manager to
# this target or past it meanwhile, this run must not report "failed" or roll anything: it re-reads what the Manager runs
# after the build wait and again before any container moves, and stops as 'ahead' (healthy, nothing changed) when
# superseded. A read that fails changes nothing -- the run goes on as before. Moves to the shared updater with pick 2.
function Stop-PimUpdaterIfSuperseded {
    param([string]$Stage)
    $nowVer = ''
    try {
        $nowApp = Get-PimAcaApp -SubscriptionId $sub -ResourceGroup $rg -Name $managerApp
        $nowRef = Split-PimImageReference -Image "$(Get-PimAcaAppImage -App $nowApp -ContainerName $container)"
        if ($nowRef) { $nowVer = "$($nowRef.tag)" }
        if ($nowRef -and $script:PimIuAdopt) { $nowEv = Get-PimUpdaterCodeEvidence -Image "$(Get-PimAcaAppImage -App $nowApp -ContainerName $container)"; $nowVer = Get-PimIuRunningCodeVersion -Tags $nowApp.tags -ImageTag $nowVer -Adopt $true @nowEv }
    } catch { return }
    $sd = Get-PimUpdateSupersededDecision -TargetVersion "$($plan.version)" -StartVersion $runningVer -NowRunningVersion $nowVer
    if (-not $sd.superseded) { return }
    Say "$($sd.message) (checked $Stage)" 'Green'
    $script:PimRunningVersion = "$($sd.now)"
    Send-PimUpdateOutcome -Action 'none' -Outcome 'ahead'
    exit 0
}

# UPDATE-GOES-ON-1: written down here when nothing had to be fetched (Test-PimUpdaterFetch does it before a fetch; one run counts once)
Open-PimUpdaterRunTo -Version "$($plan.version)" -Sequence ([int]$script:PimInvardiaSequence)
Set-PimUpdaterRunPoint -At 'making the version'

if ($plan.action -eq 'build') {
    $ctx    = Join-Path ([IO.Path]::GetTempPath()) ("pim-src-{0}.tar.gz" -f $plan.version)
    if ($script:PimInvardiaContext) {
        # §95.4: already downloaded, SHA-256-checked against the signed manifest and re-packed as the build context.
        $ctx = $script:PimInvardiaContext
        $got = @{ ok = (Test-Path -LiteralPath $ctx); bytes = $(if (Test-Path -LiteralPath $ctx) { (Get-Item -LiteralPath $ctx).Length } else { 0 }); reason = 'the verified Invardia archive is gone' }
        Say "source for $($plan.version): the verified Invardia release archive"
        # OPEN-13: the Invardia pull fetched the archive and checked it against the signed manifest during 'check'.
        Set-PimUpdTrackStage -Stage 'download' -Message 'the release archive named by the signed manifest'
        Set-PimUpdTrackStage -Stage 'verify' -Message 'manifest signature + archive SHA-256'
    } else {
        # UPDATE-SIGNED-ONLY-1: the only source is the verified Invardia archive. Without one nothing is fetched (the unsigned
        # storage-container download that lived here was removed) and the run refuses below.
        $got = @{ ok = $false; bytes = 0; reason = 'no verified Invardia release archive for this version -- the signed Invardia path is the only update source, nothing is fetched' }
    }
    if (-not $got.ok) {
        Say "  source NOT fetched: $($got.reason)" 'Red'
        Say '  refusing to roll: an environment that cannot get its approved version must say so, not quietly stay behind.' 'Red'
        Send-PimUpdateOutcome -Action 'failed' -Outcome 'failed' -ToVersion "$($plan.version)" -ErrorText "source not fetched: $($got.reason)"
        exit 1
    }
    Say ("  fetched {0:N0} bytes" -f $got.bytes) 'DarkGray'
    # R5-02: the desired-state fingerprint is read HERE, from the verified signed archive, before the build deletes it. The gate
    # (0b) uses it, and it is kept in pim.Settings 'UpdateLastBuiltBaseline' for a later run that only rolls. Never throws.
    if ($script:PimInvardiaContext -and (Get-Command Get-PimPolicyBaselineFromArchive -ErrorAction SilentlyContinue)) {
        try { $script:PimTargetBaseline = Get-PimPolicyBaselineFromArchive -ArchivePath $ctx; $script:PimTargetBaselineVersion = "$($plan.version)" }
        catch { $script:PimTargetBaseline = $null }
    }
    try {
        $reg = Split-PimImageReference -Image $plan.image
        # 🔴 REFUSE EARLY, NAMING THE CAUSE. Without this the run died several lines later on
        # "Cannot bind argument to parameter 'RegistryName' because it is an empty string" -- a
        # message about the symptom that says nothing about the Manager image it failed to read.
        if (-not $reg -or -not "$($reg.registryName)".Trim()) {
            Say "  cannot tell which registry to build in (resolved image '$($plan.image)')." 'Red'
            Say "  This environment's registry is read from $managerApp's current image; that read failed above." 'Red'
            Send-PimUpdateOutcome -Action 'failed' -Outcome 'failed' -ToVersion "$($plan.version)" -ErrorText 'cannot resolve which registry to build in'
            exit 1
        }
        # 🔴 PIM_ACR_AGENT_POOL (set on this job by Deploy-PimUpdateJob -AcrAgentPoolName) was read ONLY by the
        # host-side Invoke-PimUpdate. The in-cloud build ignored it, so a registry with public access Disabled
        # refused every nightly build ("client with IP ... is not allowed access") -- measured 2026-09-23.
        $pool = "$($env:PIM_ACR_AGENT_POOL)".Trim()
        Set-PimUpdTrackStage -Stage 'build'
        Say ("building $imageRepo`:$($plan.version) in $($reg.registryName) (the registry builds; this job only asks)" + $(if ($pool) { " on agent pool '$pool'" } else { '' }))
        # UPDATER-ACR-PUSH-RETRY (owner 2026-10-23): a push that failed on the network / a registry 5xx is retried once.
        # REGISTRY-REFUSED-1: a registry (or a build pool) that refuses throws; that is a failed build like any other: recorded and shown
        $b = try { Invoke-PimAcrRestBuildWithRetry -SubscriptionId $sub -ResourceGroup $rg -RegistryName $reg.registryName `
                -ContextPath $ctx -ImageNames @("$imageRepo`:$($plan.version)") -AgentPoolName $pool `
                -OnPoll { param($s) Say "  build $s" 'DarkGray' } `
                -OnRetry { param($r, $why, $kind) if ("$kind" -eq 'build') { Say "  build $($r.status) after $($r.seconds)s$(if ("$($r.runId)") { " (run $($r.runId))" }): $why -- a passing registry fault; building once more in 60 s" 'Yellow' } else { Say "  build $($r.status) after $($r.seconds)s (run $($r.runId)): the push to the registry failed ($why) -- a registry-side fault; building once more in 60 s" 'Yellow' } }
        } catch { @{ ok = $false; status = 'Failed'; refused = $true; runId = ''; seconds = 0; attempts = 1; detail = "the container registry of this installation did not take the build: $((("$($_.Exception.Message)") -split "`n")[0])" } }
        if (-not $b.ok) {
            Stop-PimUpdaterIfSuperseded -Stage 'after the build wait'   # UPDATE-SUPERSEDED-1: never "failed" over a newer success
            Say "  BUILD $($b.status) after $($b.seconds)s (run $($b.runId))" 'Red'
            if ("$($b.detail)".Trim()) { Say "  $("$($b.detail)".Trim())" 'Red' }
            Say '  not rolling -- there is no new image to roll to.' 'Red'
            # 🔑 action='built' even though it FAILED: the fleet view needs to know WHICH PHASE broke.
            # "the build failed" and "the roll failed" point at completely different causes.
            # A push fault keeps its own words ("the push to the registry failed") -> UPDATE-REGISTRY-PUSH-FAILED pim-upd-0103,
            # transient, never UNCLASSIFIED; any other build failure carries the run's error line for whoever reads it.
            $bErr = "build $($b.status) after $($b.seconds)s"
            if ("$($b.pushFault)".Trim()) { $bErr += ": the push to the registry failed ($($b.pushFault)) on both tries -- the next update run builds again" }
            elseif ("$($b.buildFault)".Trim()) { $bErr += ": a passing registry fault ($($b.buildFault)) on both tries" }
            if (-not "$($b.pushFault)".Trim() -and "$($b.detail)".Trim()) { $d = "$($b.detail)".Trim() -replace '\s+', ' '; if ($d.Length -gt 300) { $d = $d.Substring(0, 300) }; $bErr += ": $d" }
            # BUILD-TRANSIENT-1: a passing registry fault -> the retry statement ($null for any other failure, as before)
            $bt = Get-PimUpdaterBuildRetryStatement -Build $b -TargetVersion "$($plan.version)"; $btInfo = $bt.info; $bErr += $bt.suffix
            Send-PimUpdateOutcome -Action 'built' -Outcome 'failed' -ToVersion "$($plan.version)" -ErrorText $bErr -Retry $btInfo
            exit 1
        }
        if ([int]$b.attempts -gt 1) { Say "  the second build went through (the first, run $($b.firstRunId), failed on the push or a passing registry fault)" 'Green' }
        Say "  built in $($b.seconds)s (run $($b.runId))" 'Green'
        # Remember it, so tomorrow night is a roll and not another build. Takes effect on the NEXT
        # run by the same rule the self-stamp does -- this run already knows what it built.
        try {
            $lbWrite = { [void](Set-PimAcaJobEnvValues -SubscriptionId $sub -ResourceGroup $rg -JobName $selfJob `
                     -Values ([ordered]@{ 'PIM_UPDATE_LAST_BUILT' = "$($plan.version)" })) }
            if ($script:PimIuAdopt) { Invoke-PimUpdaterMarkedWrite -Tries 6 -Write $lbWrite } else { & $lbWrite }
        } catch { Say "  could not record the built version (it will rebuild next run): $($_.Exception.Message)" 'Yellow' }
        # R5-02: the signed release's fingerprint, at the same moment, into the install's store (only when one was read)
        if ("$($script:PimTargetBaselineVersion)" -eq "$($plan.version)") { Save-PimUpdaterLastBuiltBaseline -Version "$($plan.version)" -Baseline $script:PimTargetBaseline }
    } finally {
        Remove-Item -LiteralPath $ctx -Force -ErrorAction SilentlyContinue
    }
}

# From here on the image exists -- either this run built it, or the registry already held it.
# R5-03 (review round 1): the roll target comes ONLY from the plan (the signed version + this install's registry). The job's
# own pin (PIM_UPDATE_TARGET_IMAGE, unsigned) is never a fallback: when the Manager read failed the plan has no image, and
# the pin could name another -- older -- version than the signed manifest. No plan image = refuse; the next run reads again.
$targetImg = "$($plan.image)".Trim()
if (-not $targetImg) {
    Say "no target image could be resolved for $($plan.version) (this environment's registry was not read) -- refusing to guess; the job's own image pin is never used as the target." 'Red'
    Send-PimUpdateOutcome -Action 'failed' -Outcome 'failed' -ToVersion "$($plan.version)" -ErrorText 'no target image could be resolved'
    exit 2
}
# SHARED-IMAGE-JOB-ADOPT-1: this image waits for its roll (maybe for days, behind a running job): marked on this job, so the shared
# job's registry clean-up keeps it. The tag goes when the Manager runs it (Invoke-PimIuConverge, every run).
if ($script:PimIuAdopt -and -not $script:PimIuKeep -and $targetImg -notmatch '@' -and $targetImg -cne "$($script:PimIuManagerImage)") {
    $iuPd = Set-PimIuResourceTags -SubscriptionId $sub -ResourceGroup $rg -Kind job -Name $selfJob -Tags ([ordered]@{ ((Get-PimIuTagNames).pending) = $targetImg })
    if (-not $iuPd.ok) { Say "shared image update: $targetImg not marked as waiting for its roll ($($iuPd.detail)) -- it is built again if a clean-up takes it" 'Yellow' }
}
# UPDATE-SUPERSEDED-1: the last read before any schema or container moves
Stop-PimUpdaterIfSuperseded -Stage 'before the roll'
Set-PimUpdaterRunPoint -At 'the database step'

# ---- 0b. §56.4 -- THE SCHEMA, BEFORE ANY CONTAINER MOVES ---------------------------------------
# 🔴 THIS JOB BUILT AND ROLLED CONTAINERS AND NEVER TOUCHED SQL. An update carrying a schema change
# therefore reached a customer as a container expecting columns its database does not have --
# unattended, at 03:00, with nobody watching. R10 asks for "all phases including container, schema,
# sql backend"; this was the missing phase.
#
# 🔑 ORDER IS THE WHOLE SAFETY PROPERTY. Schema goes FIRST because migrations here are
# ADDITIVE-ONLY (§56.3): the OLD container keeps working against the NEW schema, so the window
# between the two steps is safe in a way the reverse order never is. Rolling first and gating the
# schema behind a health check is §52.18's first-deploy deadlock -- the smoke test could not pass
# until the schema existed, so the schema step was never reached.
#
# 🔒 AND IT NEVER DESTROYS DATA. The conformance builder emits DROP COLUMN for anything the locked
# spec marks deprecated; applying that unattended would delete a column and its data in every
# customer at once, and NO ROLLBACK COULD UNDO IT -- image rollback is safe precisely because
# schema change is additive. A destructive migration is an ATTENDED operation (the cutover
# ceremony owns it, with backups and an abort). Same refusal, same wording, as the host-side path
# in Invoke-PimUpdate.ps1: one rule, now enforced in both places rather than one.
#
# 📌 FAIL-SAFE DIRECTION: if the schema cannot be brought up to date, DO NOT ROLL. A container
# expecting columns that do not exist is a broken environment; staying on the current version is
# not. This is the one step whose failure must stop the update.
# 🪤 THESE LIBS ARE DOT-SOURCED HERE, NOT GUARDED WITH Get-Command. A `if (Get-Command X)` around a
# function this entry point never LOADS is the audit's INERT-CAPABILITY class: the step reports
# "skipped" truthfully and forever, and reads as covered. The first cut of this block did exactly
# that, and it would have shipped a schema step that could never run once.
. (Join-Path $solRoot 'engine/_shared/PIM-SchemaConformance.ps1')   # locked schema + conformance DDL
. (Join-Path $solRoot 'engine/_shared/PIM-UpdateLifecycle.ps1')     # Get-PimSqlUpdatePlan

# 🔑 DDL over the SAME connection path the rest of this container uses. The host-side deploy mints
# an Entra token from a cert/SPN because it runs on the build host; in here the identity is the container's
# MANAGED IDENTITY, which New-PimSqlConnection already handles. Reusing that -- rather than porting
# the host's token minting -- is both less code and more correct: there is exactly one way this
# process talks to SQL, so the schema step cannot authenticate differently from the app it is
# upgrading. GO is a client-side batch separator, so it is split here and never sent to the server.
function Invoke-PimJobSqlDdl {
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Sql)
    $c = New-PimSqlConnection -ConnectionString $ConnectionString
    $c.Open()
    try {
        foreach ($batch in ($Sql -split '(?im)^\s*GO\s*$')) {
            if (-not "$batch".Trim()) { continue }
            $cmd = $c.CreateCommand(); $cmd.CommandText = $batch; $cmd.CommandTimeout = 300
            [void]$cmd.ExecuteNonQuery()
        }
    } finally { $c.Close() }
}
# Actual columns per locked table, straight from INFORMATION_SCHEMA. A table that is absent simply
# yields no rows, which is what the planner reads as "needs CREATE".
function Get-PimJobDeployedColumns {
    param([Parameter(Mandatory)][string]$ConnectionString)
    $out = @{}
    foreach ($t in @((Get-PimLockedSqlSchema).Keys)) {
        $schemaName = ($t -split '\.')[0]; $tableName = ($t -split '\.')[1]
        $rows = @(Invoke-PimSqlQuery -ConnectionString $ConnectionString `
                    -Sql 'SELECT COLUMN_NAME FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA=@s AND TABLE_NAME=@t' `
                    -Parameters @{ s = $schemaName; t = $tableName })
        if ($rows.Count) { $out[$t] = @($rows | ForEach-Object { "$($_.COLUMN_NAME)" }) }
    }
    return $out
}

# 🔴 2026-09-13 -- THE JOB'S SQL SETTINGS NEVER REACHED THE STORE LIBRARY. Get-PimSqlConnectionString
# reads $global:PIM_SqlServer / $global:PIM_SqlDatabase, and nothing in this entry point copied the
# container's env into them (Invoke-PimEngineCore does, with Use-Cfg). So even an updater that DID carry
# PIM_SqlServer resolved no connection -- and said the environment had no store.
# 📌 Also done at the TOP of this file (§71.43) so the earlier exit paths can record their state. It is
# idempotent, and it stays HERE as well so the schema phase never depends on that having happened.
[void](Use-PimUpdaterStoreEnv)   # SCHEMA-STEP STORE RESOLUTION

# 🔴 2026-09-15 (UPD-15) -- SELF-HEAL THE STORE SETTINGS FROM THE MANAGER, DO NOT ASK A HUMAN.
# both test tenants refused every release for two nights with "updater has no PIM_SqlServer ... re-run
# Deploy-PimUpdateJob" while ca-pim-manager, which this run has ALREADY read ($app, above), named the
# store. The job now takes the Manager's values for this run and records them on its own env for the
# next one. Recording is best-effort: a failed note for tomorrow never fails tonight's update.
# 🔒 Only a copyable value is copied (a server name). An unreadable Manager, or one on a secret / vault
# pointer, resolves to 'none' and the decision below keeps refusing exactly as before.
$sqlAdminGroup = $(if ("$($env:PIM_SqlAdminGroupName)".Trim()) { "$($env:PIM_SqlAdminGroupName)".Trim() } else { 'grp-pim-sql-admins' })
$storeHeal = Resolve-PimUpdaterStoreSettings -JobServer "$($global:PIM_SqlServer)" -JobDatabase "$($global:PIM_SqlDatabase)" `
                -ManagerStore (Get-PimAcaStoreSettings -Resource $app) -ManagerApp $managerApp
if ($storeHeal.source -eq 'manager') {
    Set-Variable -Name 'PIM_SqlServer' -Scope Global -Value "$($storeHeal.server)"
    if ("$($storeHeal.database)".Trim()) { Set-Variable -Name 'PIM_SqlDatabase' -Scope Global -Value "$($storeHeal.database)" }
    Say "  store self-heal: $($storeHeal.reason)" 'Yellow'
    $ssWrite = { Save-PimUpdaterStoreSettings -SubscriptionId $sub -ResourceGroup $rg -JobName $selfJob -Writes $storeHeal.persist }
    if ($script:PimIuAdopt) { try { $saved = Invoke-PimUpdaterMarkedWrite -Tries 2 -Write $ssWrite } catch { $saved = [pscustomobject]@{ ok = $false; written = @(); reason = "$($_.Exception.Message)" } } }
    else { $saved = & $ssWrite }
    if ($saved.ok) { Say "  store settings recorded on $selfJob ($(@($saved.written) -join ', ')) -- the next run needs no copy" 'DarkGray' }
    else { Say "  NOTE: could not record the store settings on $selfJob ($($saved.reason)); this run continues with the copied values and the next run copies them again." 'Yellow' }
} elseif ($storeHeal.source -eq 'job' -and "$($storeHeal.database)".Trim() -and -not "$($global:PIM_SqlDatabase)".Trim()) {
    Set-Variable -Name 'PIM_SqlDatabase' -Scope Global -Value "$($storeHeal.database)"
}

# ---- 0-sec. ⛔ SUPERSEDED 2026-11-27 (SEC-PATCH-PIPELINE-1 pt 8, owner via Invardia "and dont run except when needed"): "NEVER
# ROLL WHILE caj-pim-secupdate SWAPS -- Wait-PimSecUpdateOtherIdle, bounded 600 s, then 'waiting'". There is no second roller
# any more: caj-pim-secupdate is never created (2e-secupdate says when one is left) and this updater applies image-only
# releases itself, so the wait is gone.
# A caj-pim-secupdate left from 3.1.70-3.1.72 is said HERE, once per run (step 2e only reports the same result again).
if (Get-Command Invoke-PimUpdaterSecUpdateRemoval -ErrorAction SilentlyContinue) { [void](Invoke-PimUpdaterSecUpdateRemoval) }
Set-PimUpdTrackStage -Stage 'migrate'   # OPEN-13: the schema goes BEFORE any container moves (additive-only)
$schemaOk = $true
$schemaRefused = $null
$schemaLoginRefusal = $null
try {
    $csUpd = $null
    try { $csUpd = Get-PimSqlConnectionString } catch { $csUpd = $null }
    # Store-less must be PROVEN from the Manager's own settings, never inferred from this job's gap.
    $tgtVerForSchema = if ("$($plan.version)".Trim()) { "$($plan.version)".Trim() }
                       else { $tr = Split-PimImageReference -Image $targetImg; if ($tr) { "$($tr.tag)" } else { '' } }
    $storeDecision = Get-PimUpdateSchemaStoreDecision -UpdaterConnection "$csUpd" `
                        -ManagerStore (Get-PimAcaStoreSettings -Resource $app) `
                        -CurrentVersion $(if ($ref) { "$($ref.tag)" } else { '' }) -TargetVersion $tgtVerForSchema `
                        -UpdateJobName $selfJob -ManagerApp $managerApp
    # SEC-LANE-1 (owner 2026-11-14): an image-only release (<release>.N of the running release -- the same code and schema)
    # swaps images only. No DDL, no database-access converge and no SCHEMA-QUIESCE wait: a running PIM job keeps its image and
    # never holds a security patch back. Decided by Get-PimImageOnlyUpdateDecision (PIM-UpdateLifecycle.ps1), from the
    # version names alone; release-pim-fix.ps1 refuses a 4-part version that changes anything but the image inputs.
    # COMMUNITY-IMAGE-PATCH-1 (b) (3.1.84): the SAME decision for a Community install (PIM_UPDATE_SOURCE=invardia-community) -- a
    # 4-part image-only version swaps images only there too; a signed manifest that says the release is NOT image-only is a full update.
    $script:PimImageOnly = Get-PimImageOnlyUpdateDecision -RunningVersion $(if ($ref) { "$($ref.tag)" } else { '' }) -TargetVersion $tgtVerForSchema -Manifest $script:PimInvardiaManifest
    if ($script:PimImageOnly.imageOnly) {
        $script:PimSchemaDeferred = $null
        Say "  schema step skipped: $($script:PimImageOnly.reason)" 'Green'
    } elseif ($storeDecision.mode -eq 'storeless') {
        Say "  $($storeDecision.message)" 'DarkGray'
    } elseif ($storeDecision.mode -eq 'unverified') {
        Say "  $($storeDecision.message)" 'Red'
        Say "  $($storeDecision.detail)" 'Yellow'
    } elseif ($storeDecision.mode -eq 'refuse') {
        Say "  $($storeDecision.message)" 'Red'
        Say "  $($storeDecision.detail)" 'Red'
        $schemaRefused = $storeDecision
        $schemaOk = $false
    } elseif (-not ($script:PimSchemaDeferred = Invoke-PimUpdaterSchemaQuiesce -Cs "$csUpd").go) {
        # SCHEMA-QUIESCE-818: a PIM job is still running at the bound (or its executions could not be read) -- NO DDL here,
        # and the run ends 'waiting' just below, before anything rolls. Nothing was stopped.
        Say '  schema step deferred: a PIM job is running -- the database is not changed under it' 'Yellow'
    } else {
        $script:PimSchemaDeferred = $null
        # UPDATES-SWITCH-WORKS-1: from the first change to the database the update has BEGUN -- if this run dies before it ends, the next
        # one finishes it, whatever the switch says by then. Cleared when the run records its outcome. A mark only: nothing in here may
        # fail the schema step, and nothing in here passes it either (the step's own checks below decide).
        try {
            if ((Get-PimUpdateCodeVersion "$($plan.version)") -and (Get-PimUpdateCodeVersion "$($plan.version)") -ne (Get-PimUpdateCodeVersion "$($script:PimRunningVersion)")) {
                Set-PimSqlSetting -ConnectionString $csUpd -Name 'UpdateBegun' -ValueJson (ConvertTo-Json -Compress -InputObject ([ordered]@{ version = "$($plan.version)"; atUtc = [datetime]::UtcNow.ToString('o') })); $script:PimUpdateBegun = "$($plan.version)"; $script:PimUpdateBegunOwn = $true
            }
        } catch { Say "  the start of the update could not be recorded ($((("$($_.Exception.Message)") -split "`n")[0])) -- the update continues" 'DarkGray' }
        Say 'applying schema updates BEFORE rolling any container (additive-only)'
        Initialize-PimSqlStore -ConnectionString $csUpd -UpdateJob
        # 3.1.92 fix round 2 (review B): the read role's DENY SELECT on pim's token tables, applied HERE (db_owner, right after
        # the claim store exists) whatever the support consent step did -- only when pim_support_read exists; read back, a
        # failed read-back is said (never "ok")
        if (Get-Command Set-PimSignedTokenReadDeny -ErrorAction SilentlyContinue) {
            $srDeny = Set-PimSignedTokenReadDeny -ConnectionString $csUpd
            Say "  $($srDeny.line)" $(if ($srDeny.ok) { 'DarkGray' } else { 'Yellow' })
            # TOKEN-DENY-EVERY-RUN-1 (3.1.93): the read-back line goes into the run record (setupFacts tokenDeny / tokenDenyDetail /
            # tokenDenyDbOwner, step 2g) -- without db_owner: read back through the support state procedure
            $script:PimTokenDenyResult = $srDeny
        }
        # SEC-100 interim (Invardia 2026-12-10): stored raw tokens -> claims + SHA-256 in place (no row deleted; enforce skipped)
        # 3.1.88 review A (blocker): the ONE audit row per install is written here, in the same audit table every updater write
        # uses (Write-PimSqlAuditEvent) -- the migration no longer relies on a writer the updater does not load
        if (Get-Command Invoke-PimSignedRequestTokenMigration -ErrorAction SilentlyContinue) {
            $srMig = Invoke-PimSignedRequestTokenMigration -ConnectionString $csUpd -Audit { param($e) Write-PimSqlAuditEvent -ConnectionString $csUpd -Actor $selfJob -ActorSource 'update' -Action 'signedrequests.database-check-3' -Target 'database check 3' -After $e }
            Say "  $($srMig.line)" $(if ($srMig.ok) { 'DarkGray' } else { 'Yellow' })
        }
        # 3.1.97 (SIGNED-MODE-DAMAGED-1): an EMPTY sign-in proof setting is judged by the audit trail HERE, before anything rolls.
        # Not read and no record of PIM's own = the old version keeps running (checked below, with the other refusals).
        $script:PimSignedTrailHold = $null
        if (Get-Command Repair-PimSignedRequestEmptySetting -ErrorAction SilentlyContinue) {
            $stTr = Repair-PimSignedRequestEmptySetting -ConnectionString $csUpd -AskTrail
            if ($stTr.line) { Say "  $($stTr.line)" $(if ($stTr.ok) { 'DarkGray' } else { 'Yellow' }) }
            if ($stTr.mustHold) { $script:PimSignedTrailHold = $stTr }
        }
        $locked  = Get-PimLockedSqlSchema
        # 🔴 2026-09-15 -- THE SHIPPED SCHEMA FILES RUN ON EVERY STORE, NOT ONLY WHEN A TABLE IS ABSENT.
        # They were gated on a LOCKED table being absent. pim.CentralAdmins is not locked, so 2.4.360's
        # guarded `ADD Replicate` never reached either test tenant -- while this step logged "schema up to date"
        # and the release rolled. Every guarded addition in these files is now applied to every existing
        # store, BEFORE the conformance plan, all files checked BEFORE any runs (a refusal applies nothing).
        # 🔒 Store-aware destructive guard (Get-PimSchemaFileApplyPlan): no DROP TABLE / TRUNCATE / DELETE /
        # UPDATE, and a DROP COLUMN only when it is guarded AND that column is absent here (inert). A file
        # that errors throws -- the schema step fails and nothing rolls.
        $colProbe = {
            param([string]$Table, [string]$Column)
            $rows = @(Invoke-PimSqlQuery -ConnectionString $csUpd -Sql 'SELECT CASE WHEN COL_LENGTH(@t, @c) IS NULL THEN 0 ELSE 1 END AS e' `
                          -Parameters @{ t = $Table; c = $Column })
            if (-not $rows.Count) { throw "no answer for COL_LENGTH($Table, $Column)" }
            ([int]"$($rows[0].e)") -eq 1
        }
        $schemaFiles = @()
        # 2026-09-18 (IMP-46): ONE shipped base-schema file. sql/local-schema.sql created only the dead
        # pim.LocalAdmins / pim.LocalResources and was retired; existing stores keep those tables (nothing
        # here drops anything). The locked schema below is now every table THIS file creates, so the
        # "still absent" check after the apply proves a first install really got its base schema.
        foreach ($rel in @('sql/platform-schema.sql')) {
            $sf = Join-Path $solRoot $rel
            if (-not (Test-Path -LiteralPath $sf)) { throw "base schema file '$rel' is missing from this payload." }
            $sqlText = [IO.File]::ReadAllText($sf)
            $fPlan = Get-PimSchemaFileApplyPlan -Sql $sqlText -Name $rel -ColumnExists $colProbe
            if (-not $fPlan.ok) {
                throw ("shipped schema file '$rel' REFUSED for unattended apply: " + (@($fPlan.violations) -join '; ') +
                       '. Nothing from the schema files was applied.')
            }
            $schemaFiles += @{ rel = $rel; sql = $sqlText; drops = @($fPlan.guardedDrops) }
        }
        foreach ($s in $schemaFiles) {
            Invoke-PimJobSqlDdl -ConnectionString $csUpd -Sql $s.sql
            $inert = @($s.drops | ForEach-Object { "$($_.table).$($_.column)" })
            Say ("  applied $($s.rel) (idempotent; guarded additions reach existing stores$(if ($inert.Count) { "; inert guarded drops: $($inert -join ', ')" }))") 'DarkGray'
        }
        # CREATE before ALTER -- planned AFTER the files, against what is now really in the database.
        $depCols = Get-PimJobDeployedColumns -ConnectionString $csUpd
        $sPlan   = Get-PimSqlUpdatePlan -DeployedColumns $depCols -LockedSqlSchema $locked `
                        -PulledSchemaVersion "$($plan.version)" -DeployedSchemaVersion "$($plan.version)"
        $absentT = @($sPlan.tables | Where-Object { $_.exists -eq $false })
        if ($absentT.Count) {
            throw ("the shipped schema was applied but these table(s) are still absent: " + (@($absentT | ForEach-Object { $_.table }) -join ', '))
        }
        foreach ($tp in @($sPlan.tables | Where-Object { $_.exists -and -not $_.conformant })) {
            $actual = @(if ($depCols.ContainsKey($tp.table)) { $depCols[$tp.table] } else { @() })
            $ddl = New-PimSqlConformanceDdl -Table $tp.table -Spec $locked[$tp.table] -ActualColumns $actual
            if (@($ddl.plan.ToDrop).Count) {
                throw ("schema upgrade for $($tp.table) would DROP column(s): " + (@($ddl.plan.ToDrop) -join ', ') +
                       '. An unattended update never destroys data -- no rollback could restore it.')
            }
            Say "  altering $($tp.table)" 'DarkGray'
            Invoke-PimJobSqlDdl -ConnectionString $csUpd -Sql $ddl.ddl
        }
        # Re-preflight against what is NOW really in the database, not against what we planned from.
        $reCols = Get-PimJobDeployedColumns -ConnectionString $csUpd
        $rePlan = Get-PimSqlUpdatePlan -DeployedColumns $reCols -LockedSqlSchema $locked `
                        -PulledSchemaVersion "$($plan.version)" -DeployedSchemaVersion "$($plan.version)"
        if ($rePlan.SqlUpdateRequired) { throw "schema re-preflight still reports drift: $($rePlan.reason)" }
        Say '  schema up to date.' 'Green'
        # Framework §12.23 P4/P9 (PIM 100.156): least-privilege access converges THROUGH THE SIGNED PROCEDURE ONLY -- the
        # updater holds no security right of its own. Not installed yet = nothing changes (the admin run installs it).
        # A failure here is reported and never blocks the update: the broad roles still carry the install.
        try {
            $acc = Invoke-PimSqlAccessConverge -ConnectionString $csUpd
            # PIM 100.156: the line names WHO converged -- "as ca-pim-update (db_owner: no)" is the proof that the updater
            # works as its own least-privilege user (the step before it leaves the SQL admin group); "as dbo" = still admin.
            $accWho = "as $(if ("$($acc.runAs)") { "$($acc.runAs)" } else { '?' }) (db_owner: $(if ($acc.dbOwner) { 'yes' } else { 'no' }); state via $($acc.via))"
            if ($acc.applied) { Say "  database access converged $accWho`: $($acc.statements) statement(s) through the signed procedure ($([int]$acc.alreadyHeld) already held); $(if ([int]$acc.extra) { "$($acc.extra) right(s) beyond the list, left as they are; " }) users $(@($acc.users) -join ', ') ($($acc.visibleUsers) visible)" 'DarkGray' }
            else { Say "  database access $accWho`: $($acc.reason)" 'DarkGray' }
            # §33.0 MORE TELEMETRY (SqlAccess): the verdict goes into UpdateState, so the heartbeat only reads it. run 2 (the
            # runtime users lost their broad roles) is visible only to an updater that is still db_owner -- else unknown.
            try {
                $accBroad = $null; $accFactsRun2 = $null; $accRun2Why = ''
                if ($acc.dbOwner -and (Get-Command Get-PimSqlAccessSetupGateSql -ErrorAction SilentlyContinue)) {
                    $accNm = Get-PimSqlAccessInstallNameMap
                    $accRow = @(Invoke-PimSqlQuery -ConnectionString $csUpd -Sql (Get-PimSqlAccessSetupGateSql -UserNames (@($accNm['pim_web']) + @($accNm['pim_engine']))))[0]
                    if ($accRow) { $accBroad = $accRow.broadUsers }
                } elseif ($acc.applied -and (Get-Command Read-PimAccessFacts -ErrorAction SilentlyContinue)) {
                    # SETUPSTEPS-TRUTH (a): a least-privilege updater does not see the other users' roles -- it asks the
                    # read-only SIGNED procedure (EXECUTE only). Absent / unsigned = $null (unknown), never a guess.
                    $accNm = Get-PimSqlAccessInstallNameMap
                    $accCs = $csUpd
                    $accFacts = Read-PimAccessFacts -Scalar { param($q) Invoke-PimSqlScalar -ConnectionString $accCs -Sql $q } -RuntimeUsers (@($accNm['pim_web']) + @($accNm['pim_engine']))
                    $accFactsRun2 = Get-PimAccessFactsRun2 -Read $accFacts
                    Say ("  database access run 2: $(if ($accFactsRun2 -eq $true) { 'done' } elseif ($accFactsRun2 -eq $false) { 'NOT done (a runtime user still holds a broad role)' } else { "not determined -- $(if ($accFacts.reason) { $accFacts.reason } else { 'none of the runtime users was found' })" }) (through the signed access facts procedure)") 'DarkGray'
                    if ($null -eq $accFactsRun2) { $accRun2Why = "the updater is not a SQL admin; $(if ($accFacts.reason) { $accFacts.reason } else { 'none of the runtime users was found through the access facts procedure' })" }
                }
                # SQLACCESS-STORED (2026-11-05): an updater that left the SQL admin group may not see the other users' roles. When
                # run 2 cannot be read live, the STORED cut-over record (the last UpdateState.sqlAccess that said run 2 done) is
                # carried -- said as stored, with the time of the read it carries and why the live read was not possible.
                $accPrev = $null
                try { $accPrev = Get-PimUpdateStateField -Object (Read-PimUpdateState -ConnectionString $csUpd) -Key 'sqlAccess' } catch { $accPrev = $null }
                $script:PimSqlAccessVerdict = New-PimSqlAccessVerdict -Converge $acc -BroadUsers $accBroad -FactsRun2 $accFactsRun2 -Previous $accPrev -Run2Reason $accRun2Why
                if ("$($script:PimSqlAccessVerdict.run2Source)" -eq 'stored') { Say "  database access run 2: done (the stored cut-over record of $($script:PimSqlAccessVerdict.run2CheckedUtc); not read live: $($script:PimSqlAccessVerdict.run2Reason))" 'DarkGray' }
            } catch { Say "  database access verdict not recorded (telemetry only; the update is unaffected): $($_.Exception.Message)" 'DarkGray' }
        } catch {
            Say "  database access NOT converged (the update continues; the broad roles still apply): $($_.Exception.Message)" 'Yellow'
            try { $script:PimSqlAccessVerdict = New-PimSqlAccessVerdict -ErrorText "$($_.Exception.Message)" } catch { Say "  database access verdict not recorded (telemetry only): $($_.Exception.Message)" 'DarkGray' }
        }
    }
} catch {
    $schemaOk = $false
    $schemaErr = "$($_.Exception.Message)"
    Say "  SCHEMA STEP FAILED: $schemaErr" 'Red'
    # 🔑 A LOGIN FAILURE NAMES THE PRINCIPAL AND THE FIX. The token SQL refused is the one this process
    # presented, so its oid is exactly who to add; the job's own identity is the fallback.
    $who = Get-PimJwtPrincipal -Token $global:PIM_SqlAccessToken
    $whoOid = "$($who.oid)"
    if (-not $whoOid -and $schemaErr -match '(?i)Login failed|18456|token-identified') {
        try {
            $selfIdObj = Invoke-PimArm -Method GET -ApiVersion $script:PimAcaApi `
                            -Path "/subscriptions/$sub/resourceGroups/$rg/providers/Microsoft.App/jobs/$selfJob"
            # the identity this job SIGNS IN AS (id-pim-updater after the identity move), not only its system identity
            $whoOid = $(if (Get-Command Resolve-PimUpdPermEngineObjectId -ErrorAction SilentlyContinue) { Resolve-PimUpdPermEngineObjectId -Job $selfIdObj } else { "$($selfIdObj.identity.principalId)" })
        } catch { }
    }
    $schemaLoginRefusal = Get-PimUpdateSchemaLoginRefusal -ErrorText $schemaErr -PrincipalObjectId $whoOid -PrincipalAppId "$($who.appid)" `
                              -SqlServer "$($global:PIM_SqlServer)" -GroupName $sqlAdminGroup -UpdateJobName $selfJob
    if ($schemaLoginRefusal) {
        Say "  $($schemaLoginRefusal.message)" 'Red'
        Say "  $($schemaLoginRefusal.detail)" 'Red'
    }
}
if ($schemaOk -and $script:PimSchemaDeferred -and -not $script:PimSchemaDeferred.go) {
    # SCHEMA-QUIESCE-818: WAITING, not failed -- PIM keeps running its current version. ROLL-RETRY-1: this 'schema' / 'waiting'
    # record is what the next 15-minute run reads (Get-PimUpdateRetryDecision) to retry the roll.
    Say 'NOT ROLLING: a PIM job is still running, and the database is never changed under a run.' 'Yellow'
    Send-PimUpdateOutcome -Action 'schema' -Outcome 'waiting' -ToVersion "$($plan.version)" -ErrorText "$($script:PimSchemaDeferred.line)"
    exit 0
}
if ($schemaRefused) {
    Say 'NOT ROLLING: this release may need schema changes, and this updater cannot reach the store to' 'Red'
    Say "             verify them: $managerApp could not be read, or names its store through a secret or vault pointer." 'Red'
    Send-PimUpdateOutcome -Action 'schema' -Outcome 'failed' -ToVersion "$($plan.version)" -ErrorText "$($schemaRefused.errorText)"
    exit 1
}
if ($schemaLoginRefusal) {
    Say "NOT ROLLING: the schema could not be verified -- the updater's identity needs its own database user (re-run Deploy-PimUpdateJob.ps1 as an SQL admin), not the SQL admin group '$sqlAdminGroup'." 'Red'
    Send-PimUpdateOutcome -Action 'schema' -Outcome 'failed' -ToVersion "$($plan.version)" -ErrorText "$($schemaLoginRefusal.errorText)"
    exit 1
}
if ($script:PimSignedTrailHold) {
    # never silent: the run record says it every time (waiting, then attention from the third run in a row), and the third run
    # reports it to Invardia once (one fix request); retried on every update run
    $stH = $script:PimSignedTrailHold
    Say 'NOT ROLLING: the sign-in proof setting is empty and the audit trail that says what it was could not be read; the current version keeps running.' 'Yellow'
    if ([int]$stH.failedRuns -ge 3) {
        try { $stRep = Register-PimTrustStaleReport -Job (Get-PimRollHungFixJob) -Part 'signed-mode-trail' -Code 'signed-mode-trail-unread' -SinceUtc "$($stH.firstFailUtc)" -GetSetting { param($n) Get-PimSqlSettingRaw -ConnectionString $csUpd -Name $n } -SetSetting { param($n, $v) Set-PimSqlSetting -ConnectionString $csUpd -Name $n -ValueJson (ConvertTo-Json -InputObject $v -Depth 6 -Compress) }
              Say "  reported to Invardia: $(if ($stRep.registered) { 'registered' } else { "not registered -- $($stRep.reason)" })" 'DarkGray' } catch { Say "  not reported to Invardia: $((("$($_.Exception.Message)") -split "`n")[0]) -- the next run reports it" 'Yellow' }
    }
    Send-PimUpdateOutcome -Action 'schema' -Outcome $(if ([int]$stH.failedRuns -ge 3) { 'attention' } else { 'waiting' }) -ToVersion "$($plan.version)" -ErrorText "$($stH.line) (update run $([int]$stH.failedRuns) in a row)"
    exit 0
}
if (-not $schemaOk) {
    Say 'NOT ROLLING: the schema could not be brought up to date, and a container expecting columns' 'Red'
    Say '             that do not exist is worse than staying on the current version.' 'Red'
    Send-PimUpdateOutcome -Action 'schema' -Outcome 'failed' -ToVersion "$($plan.version)" -ErrorText 'schema step failed; roll refused'
    exit 1
}

# ---- 0b. THE DESIRED-STATE GATE (BUG-231) -----------------------------------------------------
# 🔴 THE BUG-55 GATE EXISTED ONLY ON THE HOST-SIDE PATH, AND THAT IS THE PATH NOBODY RUNS ANY MORE.
# `Update-PimContainers` refuses to roll an image whose policy baseline differs from the one recorded
# on the app, because within one tick the engine starts converging EVERY managed scope onto the new
# baseline -- that is how 217 of 325 production group policies were rewritten overnight. This job
# rolls the same app, unattended, at 03:00, and had no such check at all.
# WHAT IS COMPARED: the templates the TARGET version ships (read out of the source archive, the only
# statement of that version's content this job ever holds) against the fingerprint recorded on the
# Manager app. Same decision function as the host-side gate -- Compare-PimPolicyBaseline -- so there
# is ONE rule, not a second copy that can drift from it.
# 🔒 A CHANGED BASELINE REFUSES. The operator's way past is PIM_UPDATE_ACCEPT_BASELINE_CHANGE=1 on
# THIS environment's update job -- deliberate, per environment, and named in the refusal. The reason:
# an unattended process must not decide
# on its own that a desired-state change is acceptable.
# 🪤 UNKNOWN IS NOT CHANGED. No recording yet (first roll, or a resource older than the gate) and an
# unreadable archive BOTH mean "cannot tell" -- they warn and PROCEED. Blocking on "cannot tell"
# would freeze a fleet at 03:00 over a failed download, and would make the gate impossible to roll
# out in the first place.
Set-PimUpdTrackStage -Stage 'apply'     # OPEN-13: the roll -- its desired-state gate, the Manager, then every job
$blAccept = ("$($env:PIM_UPDATE_ACCEPT_BASELINE_CHANGE)".Trim() -eq '1' -or [bool]$script:PimWayBack)   # UPDATE-WAY-BACK-1: the version before ran here with these rules
try {
    $tgtBaseline = $null; $blSigned = $false; $blWhy = ''
    if ("$srcUrlTpl".Trim() -and (Test-PimInvardiaSourceAddress -SourceUrl $srcUrlTpl)) {
        # R5-02: the signed path. invardia:// is not a web address -- a plain download of it always failed, so the gate said
        # SKIPPED on every signed run. The fingerprint comes from the VERIFIED signed archive instead: read by this run before
        # its build, or recorded in the install's pim.Settings by the run that built this version (a store that cannot be read =
        # cannot tell, never SKIPPED).
        $blSigned = $true
        $lbb = @{ ok = $true; stamp = '' }
        if (-not ($script:PimTargetBaseline -and "$($script:PimTargetBaselineVersion)" -eq "$($plan.version)")) { $lbb = Read-PimUpdaterLastBuiltBaseline }
        $sbl = Resolve-PimSignedTargetBaseline -Version "$($plan.version)" -Built $script:PimTargetBaseline -BuiltVersion "$($script:PimTargetBaselineVersion)" `
                   -Stamp "$($lbb.stamp)" -StoreUnreadable:(-not $lbb.ok)
        $tgtBaseline = $sbl.baseline; $blWhy = "$($sbl.reason)"
        if ($tgtBaseline) { Say "  desired-state fingerprint $blWhy" 'DarkGray' }
    } elseif ("$srcUrlTpl".Trim() -and (Get-Command Get-PimPolicyBaselineFromArchive -ErrorAction SilentlyContinue)) {
        $blCtx = Join-Path ([IO.Path]::GetTempPath()) ("pim-bl-src-{0}.tar.gz" -f $plan.version)
        try {
            $blGot = Get-PimUpdateSourceArchive -Url (Resolve-PimUpdateSourceUrl -Template $srcUrlTpl -Version $plan.version) -OutFile $blCtx
            if ($blGot.ok) { $tgtBaseline = Get-PimPolicyBaselineFromArchive -ArchivePath $blCtx }
        } finally { Remove-Item -LiteralPath $blCtx -Force -ErrorAction SilentlyContinue }
    }
    if ($blSigned -and (-not $tgtBaseline -or -not "$($tgtBaseline.hash)".Trim())) {
        Say "  desired-state check: cannot tell -- $blWhy. Proceeding (unknown is not changed); the next build of a signed release records it." 'Yellow'
    } elseif (-not $tgtBaseline -or -not "$($tgtBaseline.hash)".Trim()) {
        Say '  desired-state check SKIPPED -- the target version''s policy templates could not be read (no source archive, or it could not be opened). Proceeding; the roll is not gated on a check that could not run.' 'Yellow'
    } else {
        $recBl = ''
        try {
            $appObj = Invoke-PimArm -Method GET -ApiVersion $script:PimAcaApi -Path "/subscriptions/$sub/resourceGroups/$rg/providers/Microsoft.App/containerApps/$managerApp"
            if ($appObj -and $appObj.tags) { $recBl = "$($appObj.tags.'pim-policy-baseline')".Trim() }
            if ($recBl -eq 'None') { $recBl = '' }
        } catch { $recBl = '' }
        $blV = Compare-PimPolicyBaseline -Current $tgtBaseline -RecordedHash $recBl -RecordedTemplates @{} -Accept:$blAccept
        Say ("desired-state check: {0} policy template(s), fingerprint {1}" -f $tgtBaseline.count, $tgtBaseline.hash) 'DarkGray'
        if ($blV.unknown) {
            Say "  $($blV.reason) -- rolling and RECORDING it, so the next run can answer this." 'Yellow'
        } elseif ($blV.changed -and -not $blV.allowed) {
            Say "NOT ROLLING: $($blV.reason)" 'Red'
            Say '  This image changes what the engine WANTS, not just how it works: within one tick it would start' 'Red'
            Say '  converging every managed scope onto the new baseline (217 of 325 production group' 'Red'
            Say '  policies were rewritten overnight).' 'Red'
            Say "  If that is the point of this release, set PIM_UPDATE_ACCEPT_BASELINE_CHANGE=1 on $selfJob and re-run." 'Yellow'
            Send-PimUpdateOutcome -Action 'none' -Outcome 'failed' -ToVersion "$($plan.version)" `
                -ErrorText "refused: policy baseline would change ($($blV.reason)); set PIM_UPDATE_ACCEPT_BASELINE_CHANGE=1 to accept"
            exit 1
        } elseif ($blV.changed) {
            Say "  $($blV.reason) -- PROCEEDING because PIM_UPDATE_ACCEPT_BASELINE_CHANGE=1. This roll WILL change desired state." 'Yellow'
        } else {
            Say "  $($blV.reason)" 'Green'
        }
    }
} catch {
    Say "  desired-state check could not run ($($_.Exception.Message)) -- proceeding; a check that failed is not a refusal." 'Yellow'
}

# ---- 0c. IMAGE-PRUNE CONTRACT point 2 (framework IMAGE-PATCH-1, Invardia 2026-11-12) -- WHAT RUNS BEFORE THE ROLL ----------
# Every image the apps and jobs of this install run NOW, read BEFORE anything rolls: after a healthy update the registry
# clean-up (3b) keeps them as the previous release. A failed read = $null = the clean-up deletes nothing. Never fails the update.
$prPreRoll = $null
try {
    $prPreLs = "$((Split-PimImageReference -Image $targetImg).loginServer)"
    $prPreRes = @(Get-PimRegistryPruneResources -SubscriptionId $sub -ResourceGroup $rg -ApiVersion $script:PimAcaApi)   # apps + jobs + active revisions (multi mode)
    $prPreRoll = @(Get-PimRegistryLiveImages -Resources $prPreRes -LoginServer $prPreLs -WithSource | ForEach-Object { @{ image = "$($_.image)"; by = "$($_.by), before the roll" } })
    Say "registry: $(@($prPreRoll).Count) image reference(s) run before the roll (kept by the clean-up after it)" 'DarkGray'
} catch { $prPreRoll = $null; Say "registry: what runs before the roll could not be read ($((("$($_.Exception.Message)") -split "`n")[0])) -- the clean-up after it deletes nothing" 'DarkGray' }

# ---- 0-esb. ENV-SUPERADMIN-BIND-1 -- the PIM_SuperAdmins binding is written BEFORE the Manager rolls, so the new Manager
# (which grants env SuperAdmin on the bound object id only) never starts without it. Inert for the running old Manager.
if (Get-Command Invoke-PimUpdaterEsbStep -ErrorAction SilentlyContinue) { Invoke-PimUpdaterEsbStep -When 'before the roll' }
# ---- 0-ag. DATA-PIM-001 (framework DATA-IN-SQL-1 point 2a; 3.1.107) -- MANAGER ACCESS INTO pim.AccessGrant, BEFORE THE ROLL ----
# The new Manager reads ONLY the access table (by object id + tenant id). The import is proven row by row first; when it is not
# (a store that cannot be read, a grant that was not written, a difference), a Manager older than 3.1.109 does NOT roll -- its people
# would otherwise lose their access (from 3.1.109 on the Manager uses the old list until the copy has run: said and reported, not
# held -- Test-PimAccessGrantCopyHoldsRoll). Waiting, never failed; the next run tries again. Once the table was in step, a later re-sync
# that is not in step is said and recorded but never holds a roll again (Invoke-PimAccessGrantMigration ok = everInStep).
if (Get-Command Invoke-PimUpdaterAccessGrantStep -ErrorAction SilentlyContinue) {
    $agBefore = Invoke-PimUpdaterAccessGrantStep -When 'before the roll'
    # only a copy that is not complete can hold it, and only for a Manager older than 3.1.109; the refusal of direct writes never does
    if (-not $agBefore.ok -and -not (Test-PimAccessGrantCopyHoldsRoll -RunningVersion "$($script:PimRunningVersion)")) {
        Say 'Manager access is not copied completely yet: WARNING, the update goes on (PIM Manager uses the earlier access list until the copy is complete; tried again on the next run).' 'Yellow'
    }
    elseif (-not $agBefore.ok) {
        Say 'NOT ROLLING: Manager access could not be copied into the access table with zero differences; the current version keeps running.' 'Yellow'
        Send-PimUpdateOutcome -Action 'schema' -Outcome 'waiting' -ToVersion "$($plan.version)" -ErrorText 'Manager access not yet copied into pim.AccessGrant; the roll waits'
        exit 0
    }
}
# ---- 0-iu. SHARED-IMAGE-JOB-ADOPT-1 -- THE MID-ROLL MARKER, SET BEFORE THE FIRST RESOURCE MOVES (adoption on only) --------------
# invardia-updater-phase = 'rolling' on this job: Invardia's shared image-update job waits while it is set, so the two never
# write the same resources at once. Cleared ('idle') in Send-PimUpdateOutcome on every failure exit, on the healthy path after
# the revision clean-up.
# Then what runs is read AGAIN: a swap that landed since this run planned is kept, never rolled back; one still being proven ends
# this run (nothing moves, the next run looks again).
$iuWriteCode = ''
if ($script:PimIuAdopt) {
    $iuEnter = Enter-PimUpdaterSharedImageRoll -TargetVersion "$($plan.version)" -TargetImage $targetImg
    if (-not $iuEnter.go) {
        Say "nothing rolled: $($iuEnter.reason)" 'Yellow'
        if ($iuEnter.failed) {
            Send-PimUpdateOutcome -Action 'none' -Outcome 'failed' -ToVersion "$($plan.version)" -ErrorText "nothing rolled: $($iuEnter.reason)"
            exit 1
        }
        Send-PimUpdateOutcome -Action 'none' -Outcome 'ok'
        exit 0
    }
    # (the code of the replaced image not known = its runs cannot be judged: none is stopped for its image)
    $script:PimIuSameCode = [bool]($iuEnter.same -or -not $iuEnter.known)
    $script:PimIuKeep = "$($iuEnter.keep)"
    if ($script:PimIuKeep) {
        $script:PimIuKeepVersion = ConvertTo-PimIuCodeVersion -Value "$($plan.version)"
        if ($script:PimIuKeep -cne $targetImg) { Say "the install runs a newer Microsoft image under the same code $($script:PimIuKeepVersion) -- kept: $($script:PimIuKeep)" 'Cyan'; $targetImg = $script:PimIuKeep }
    }
    # the code every write below puts on: invardia-code-version goes out IN the image's own write
    $iuWriteCode = ConvertTo-PimIuCodeVersion -Value "$($plan.version)"
}
# ---- 1. the Manager ---------------------------------------------------------------------------
Set-PimUpdaterRunPoint -At 'the page'
Say "rolling $managerApp -> $targetImg"
# PIM 100.114 (framework 12.16 CONVERGE-DEFAULTS): the roll is a read-modify-write of the WHOLE template -- whatever size
# the Manager runs goes back unchanged -- and when it is below the product size (4 CPU / 8 GiB, raise only; the customer's
# PIM_Bootstrap_Cpu_Manager / PIM_Bootstrap_Memory_Manager on this job wins) the SAME write raises it: one write, one
# restart, never an image PATCH followed by a size PATCH (the second is refused 409 OperationInProgress).
$mgrSizeEnv = @{}; foreach ($ev in [Environment]::GetEnvironmentVariables().GetEnumerator()) { $mgrSizeEnv["$($ev.Key)"] = "$($ev.Value)" }
# UPDATE-WAY-BACK-1: the page is on this version already, so it was in use and the rule for a version that worked counts -- unless it is written down that it never
# answered here. No note (the run was stopped, the note could not be written, or an earlier updater put it on) = it was in use. "Being tried" = the run that put it on
# was stopped before it could say how that ended: also in use, so a security release stays, that is said, and the next newer version is installed as usual.
$rlLeaves = ''
if ("$(Get-PimAcaAppImage -App $app -ContainerName $container)" -ceq $targetImg) {
    $rlCode = Get-PimUpdateCodeVersion "$($plan.version)"; $rlNever = $false
    try {
        $rlCs = "$(Get-PimUpdaterStoreCsHealed)"; $rlF = ConvertFrom-PimUpdateFirstStart -Stored (Get-PimSqlSettingRaw -ConnectionString $rlCs -Name (Get-PimUpdateFirstStartSetting))
        $rlGood = Get-PimUpdateCodeVersion (ConvertTo-PimUpdateStateVersion "$(Get-PimUpdateStateField -Object (Read-PimUpdateState -ConnectionString $rlCs) -Key 'lastSuccessVersion')")
        $rlNever = [bool]($rlF.read -and -not $rlF.cameUp -and -not $rlF.trying -and $rlF.version -and (Get-PimUpdateCodeVersion $rlF.version) -eq $rlCode -and $rlGood -ne $rlCode)
    } catch { $rlNever = $false }
    if (-not $rlNever) { $rlLeaves = "$($plan.version)" }
}
[void](Save-PimUpdaterFirstStart -Version "$($plan.version)" -Trying)   # before the image is changed
$roll = Invoke-PimAcaRoll -SubscriptionId $sub -ResourceGroup $rg -Name $managerApp -Image $targetImg `
                          -ContainerName $container -Resize { param($rzContainer, $rzApp) Get-PimManagerAppResize -Container $rzContainer -App $rzApp -Environment $mgrSizeEnv } -CodeVersion $iuWriteCode -MayGoBack { param($Image) Test-PimUpdaterMayGoBack -Image $Image -Leaving $rlLeaves } -HealthCheck { Test-PimUpdaterManagerHealthy }

if ($roll.reason) { Say "  $($roll.reason)" 'DarkGray' }
Say "  versions in Azure: newest '$($roll.latestRevision)', ready '$($roll.latestReadyRevision)' -- $($roll.serves)" 'DarkGray'
if ($roll.resized) {
    Say ("  sizing: $($roll.sizeDetail) -- in the same write as the image" + $(if ($roll.sizeConfirmed) { '; read back' } else { '; the size did NOT read back -- checked again below' })) $(if ($roll.sizeConfirmed) { 'Cyan' } else { 'Yellow' })
}
if (($roll.rolled -or $roll.alreadyOnImage) -and $roll.healthy -eq $true) { [void](Save-PimUpdaterFirstStart -Version "$($plan.version)" -CameUp) }
if ($roll.healthy -eq $true -and $targetImg -ceq "$loginServer/${imageRepo}:$($plan.version)") {
    # the fingerprint of the image that works here: the way back to it later
    try {
        $wkCs = "$(Get-PimUpdaterStoreCsHealed)"; $wkJ = Add-PimUpdateWorkedImage -Stored (Get-PimSqlSettingRaw -ConnectionString $wkCs -Name (Get-PimUpdateWorkedImagesSetting)) -Version "$($plan.version)" -Digest (Get-PimRegistryTagDigest -Version "$($plan.version)" -LoginServer $loginServer -Repository $imageRepo) -Fresh:([bool]$roll.rolled)
        if ($wkJ) { Set-PimSqlSetting -ConnectionString $wkCs -Name (Get-PimUpdateWorkedImagesSetting) -ValueJson $wkJ }
    } catch { Say "  the image that works here was not written down ($((("$($_.Exception.Message)") -split "`n")[0])) -- the next run tries again" 'Yellow' }
}
# also when the run that put it on was killed and this one puts the version before back: a version that stops the update job each time is left out after three times
$rlTries = $(if ($roll.rolledBack) { Save-PimUpdaterFirstStart -Version "$($plan.version)" -BackTo $(if ($roll.alreadyOnImage) { "$((Split-PimImageReference -Image "$($roll.from)").tag)" } else { "$($script:PimRunningVersion)" }) } else { '' })
if ($roll.rolled -and $roll.healthy -eq $false) {
    Say "  UNHEALTHY after the roll -- rolled back: $($roll.rolledBack)" 'Red'
    Send-PimUpdaterNotBack -Version "$($plan.version)" -Reason "$($roll.reason)"
    # OPEN-13: the health check failed; a roll back ends the run rollback -> done "rolled back"
    Set-PimUpdTrackStage -Stage 'health'; $script:PimUpdTrackRolledBack = [bool]$roll.rolledBack
    # SUP-2026-00424 (2026-11-05): the reason rides along, so the failure catalog tells a health check that could not READ
    # the app (UPDATE-HEALTH-UNREAD) from a version that really was unhealthy (UPDATE-ROLLED-BACK) -- never UNCLASSIFIED.
    Send-PimUpdateOutcome -Action 'rolled' -Outcome 'failed' -ToVersion "$($plan.version)" -ErrorText ("unhealthy after the roll; rolledBack=$($roll.rolledBack)" + $(if ("$($roll.reason)".Trim()) { "; $((("$($roll.reason)") -split "`n")[0])" }) + $rlTries)
    exit 1
}
if (-not $roll.rolled -and $roll.reason -notmatch 'already on this image') {
    Say "  the Manager did NOT roll: $($roll.reason)" 'Red'
    Send-PimUpdaterNotBack -Version "$($plan.version)" -Reason "$($roll.reason)"
    # R5-01 (review round 1): a failed provision is now rolled back by Invoke-PimAcaRoll; the run records it
    $script:PimUpdTrackRolledBack = [bool]$roll.rolledBack
    Send-PimUpdateOutcome -Action 'rolled' -Outcome 'failed' -ToVersion "$($plan.version)" -ErrorText "the Manager did not roll: $($roll.reason)$rlTries"
    exit 1
}
# R5-01 (review round 1): "already on this image" was returned healthy=$true without a check, so a Manager whose roll
# failed the night before was recorded rolled/ok and the jobs were rolled onto it. Now the roll health-checks it; not
# healthy (or not verified) = the run fails here, BEFORE any job moves. UPDATE-KILLED-NO-WAY-BACK-1: the roll itself has put back
# what ran before it when it could (an update that was stopped, or a version that broke later); its reason says so, or why not.
if ($roll.alreadyOnImage -and $roll.healthy -ne $true) {
    Send-PimUpdaterNotBack -Version "$($plan.version)" -Reason "$($roll.reason)"
    Say "  the Manager is already on $targetImg but is NOT healthy: $($roll.reason)" 'Red'
    Set-PimUpdTrackStage -Stage 'health'; $script:PimUpdTrackRolledBack = [bool]$roll.rolledBack
    Send-PimUpdateOutcome -Action 'rolled' -Outcome 'failed' -ToVersion "$($plan.version)" -ErrorText ("$(if ($roll.rolledBack) { 'unhealthy after the roll; rolledBack=True' } else { 'unhealthy' }): the Manager is already on the target image but not healthy; $((("$($roll.reason)") -split "`n")[0])$rlTries")
    exit 1
}

Set-PimUpdaterRunPoint -At 'the page is healthy'

# ---- 1b. RECORD THE DESIRED-STATE BASELINE THIS ROLL PUT IN PLACE (BUG-229) -------------------
# 🔴 THE SELF-UPDATE PATH NEVER TOUCHED THE BUG-55 RECORDING, AND THAT IS WHY THE HOST-SIDE GATE
# JAMS SHUT. `Update-PimContainers.ps1` writes the `pim-policy-baseline` tag after every verified
# roll; this job rolls the very same app through ARM and wrote nothing -- so on every environment
# that self-updates, the IMAGE moved while the TAG stayed frozen at whatever the last host-side
# roll happened to record.
# Measured 2026-09-20: internal ran 2.4.381 (templates `10b3bf2031bacf0c`) with the tag still at
# `856bb5f1b9b009ec`; both test tenants at `ff26419374c19ebb`. None of those three values matches
# ANY released version -- the fingerprint is taken from the working tree at roll time, so a roll
# from a mid-edit tree records a number no release ever had.
# The consequence is not cosmetic: the host-side nightly then refuses every roll for the rest of
# time. Measured 2026-09-13 on internal -- "recorded ff26419374c19ebb -> current aadd78a1d9338aec",
# deployed=False -- and until BUG-228 there was no parameter with which to tell it to accept.
# ⚠️ A gate that can never go green is a gate people learn to pass reflexively. That is how BUG-55
# happened in the first place, so leaving the recording to rot is itself a safety regression.
#
# WHAT IS RECORDED: the fingerprint the NEWLY ROLLED Manager seeded into its own store
# (`pim.Settings['PolicyTemplates'].fingerprint`) -- i.e. what this environment's desired state now
# IS, which is precisely what the gate compares a tree against. Read AFTER the health check,
# because the Manager writes it while it boots; retried briefly for the same reason.
# 🔒 BEST EFFORT, ALWAYS. A recording that fails must never fail an update that already rolled and
# is healthy -- it degrades to "unknown" on the next host-side roll, which WARNS rather than blocks.
# 📌 STILL OPEN (operator decision): this records, it does not GATE. The BUG-55 refusal exists only
# on the host-side path, so an unattended 03:00 self-update still rolls a baseline change with no
# check at all. Gating here would block the fleet unattended, which is not a call to make silently.
try {
    $blFp = ''
    if ("$csUpd".Trim() -and (Get-Command Invoke-PimSqlQuery -ErrorAction SilentlyContinue)) {
        foreach ($attempt in 1..6) {
            $raw = ''
            try {
                # the database reads the fingerprint out of the templates, which are several megabytes
                $r = @(Invoke-PimSqlQuery -ConnectionString $csUpd -Sql "SELECT CASE WHEN ISJSON(ValueJson) = 1 THEN JSON_VALUE(ValueJson, '$.fingerprint') END AS v FROM pim.Settings WHERE [Name]='PolicyTemplates'")
                if ($r.Count) { $raw = "$($r[0].v)" }
            } catch { $raw = '' }
            $blFp = "$raw".Trim()
            if ($blFp) { break }
            Start-Sleep -Seconds 10
        }
    }
    if (-not $blFp) {
        Say '  policy baseline NOT recorded: no template fingerprint in the store yet (the next host-side roll reports it as UNKNOWN, which warns rather than blocks).' 'Yellow'
    } else {
        $blScope = "/subscriptions/$sub/resourceGroups/$rg/providers/Microsoft.App/containerApps/$managerApp"
        # 🪤 Merge, never replace: a PATCH that sets `tags` wholesale would silently delete the
        # customer's own cost-centre/owner tags as a side effect of an update. This is the same
        # Microsoft.Resources/tags Merge operation `az tag update --operation Merge` performs.
        [void](Invoke-PimArm -Method PATCH -ApiVersion '2021-04-01' `
                 -Path "$blScope/providers/Microsoft.Resources/tags/default" `
                 -Body @{ operation = 'Merge'; properties = @{ tags = @{ 'pim-policy-baseline' = $blFp } } })
        Say "  recorded policy baseline $blFp on $managerApp" 'DarkGray'
    }
} catch { Say "  could not record the policy baseline (update unaffected): $($_.Exception.Message)" 'Yellow' }

# 🔴 A COMPONENT LEFT ON THE OLD BUILD IS A FAILED UPDATE, NOT A WARNING.
# Every job below used to swallow its own failure and let the run exit 0, so an environment could be
# reported "updated" with its engine still on the previous image -- a skew that is invisible until
# the GUI and the job that does the work behave differently. Counted here and surfaced at the end.
$jobFailed = @()
# B8: kept SEPARATE from $jobFailed on purpose. A job that is still on the previous build is a
# failed update; this job failing to re-stamp ITSELF only defers which image its NEXT run starts
# from, and must not turn a healthy, rolled environment into a red execution.
$selfStampDeferred = ''
# §71.44 -- what this run did to ITSELF, for the follow-up decision at the very end.
$selfImageBefore = ''; $selfStamped = $false

# ---- 2. the tick job --------------------------------------------------------------------------
# Named explicitly rather than left to discovery: it is the one job whose skew from the Manager
# matters most, and it must be rolled even in the odd case where it runs a different repository.
# 3.1.97: first the engine's own sign-in audience, read back. On enforce, or when the mode cannot be read (asked twice), an engine without it keeps its version.
$eaMode = 'unknown'
foreach ($eaTry in 1, 2) {
    try { $eaMode = (Get-PimSignedRequestConfig -Value (Get-PimSignedRequestStored -ConnectionString (Get-PimSqlConnectionString))).mode } catch { $eaMode = 'unknown' }
    if ($eaMode -in @('off', 'observe', 'enforce')) { break }
    if ($eaTry -eq 1) { Start-Sleep -Seconds 5 }
}
$eaHold = Get-PimEngineRollHold -Result (Invoke-PimUpdaterEngineAudience) -Mode $eaMode
if ($eaHold -and $tickJob) {
    # nothing to roll (a night without a new version, or updates switched off) = nothing held back: said, never a failed run
    $eaCur = ''; try { $eaCur = "$(@((Invoke-PimArm -Method GET -Path "/subscriptions/$sub/resourceGroups/$rg/providers/Microsoft.App/jobs/$tickJob" -ApiVersion $script:PimAcaApi).properties.template.containers)[0].image)" } catch { $eaCur = '' }
    if (Test-PimAcaRollNoop -From $eaCur -TargetImage "$targetImg") { Say "  tick job: already on $targetImg ($eaHold)" 'Yellow' }
    else { $jobFailed += $tickJob; Say "  tick job not rolled: $eaHold" 'Yellow' }
}
elseif ($tickJob) {
    try {
        Say "rolling the tick job $tickJob"
        [void](Invoke-PimArmBusyRetry -Write { Set-PimAcaJobImage -SubscriptionId $sub -ResourceGroup $rg -Name $tickJob -Image $targetImg -ContainerName $jobContainer -CodeVersion $iuWriteCode })
    } catch { $jobFailed += $tickJob; Say "  tick job not rolled: $($_.Exception.Message)" 'Yellow' }
    # UPDATE-NOW v4 (Invardia 2026-12-23; owner 2026-12-15: "running jobs will continue to run, as we rip and replace the image"):
    # an update NEVER stops a running run -- a code release included (superseded: PIM 100.166 (b) / framework 12.24 "stop a run
    # that started on the OLD image right after the roll"). A run still on the old version finishes on its own; the next run
    # starts on the new image. The line below only SAYS so (read only, Get-PimAcaJobOtherVersionExecutions). A run that makes no
    # progress for a long time is handled by the hung-run rule (ROLL-HUNG-1), never because of its version; a step that cannot run
    # beside an old run waits for it in the schema quiesce. Only after a roll that landed; never fails the update.
    if ($tickJob -notin $jobFailed -and "$targetImg".Trim()) {
        try {
            $ov = Get-PimAcaJobOtherVersionExecutions -SubscriptionId $sub -ResourceGroup $rg -Name $tickJob -KeepImage $targetImg -ImageOnly:([bool]($script:PimImageOnly -and $script:PimImageOnly.imageOnly)) -KeepCodeVersion $iuWriteCode -SameCode:([bool]$script:PimIuSameCode)
            Say "  $($ov.detail)" $(if (-not $ov.ok) { 'Yellow' } else { 'DarkGray' })
        } catch { Say "  old-version runs not checked: $($_.Exception.Message)" 'Yellow' }
    }
}

# ---- 2a + 2d. 100.31 / 100.37 / 100.40 (framework 12.15 + 12.16) -- CONVERGE THE INSTALL DEFAULTS, ON EVERY UPDATE ----
# The tick's size for this tenant (Invoke-PimJobSizingUpdate with the run history = self-correct), the database tier / max
# size (Invoke-PimSqlTierUpdate), then the other install defaults (Invoke-PimUpdateConvergeDefaults). ONE function
# (Invoke-PimUpdaterConvergeStep, top of this file), also run on the 'ahead' exit. Never fails the update.
Invoke-PimUpdaterConvergeStep -When 'after the roll'
# SCHEMA-QUIESCE-818: the last database change of this run is done (schema, access, as-built) -- the scheduled jobs go on.
Clear-PimUpdaterSchemaHold

Set-PimUpdaterRunPoint -At 'the other jobs'
# ---- 2b. §53.5 -- EVERY OTHER JOB IN THIS ENVIRONMENT THAT RUNS THE SAME IMAGE -----------------
# 🔴 The hardcoded three (Manager, tick, self) left everything else to drift FOREVER. Measured at an
# MSP slave: after a GREEN update execution, `ca-pim-downlink-s6` was still on a digest with NO TAG
# -- a dangling manifest from a build whose tag had since moved, so the job was running code nobody
# could name. MSP topologies are exactly where the extra jobs live, so the set the updater knows
# about by name was never going to be the set the environment actually has.
# 🔒 Same REPOSITORY only. This process holds Contributor on the whole resource group; a customer's
# own job living in it is not ours to retag, and pointing it at the Manager image would break it.
# The decision is in Get-PimAcaJobRollPlan so it is provable offline rather than trusted at 03:00.
$discovered = 0
$verifyJobs = @($tickJob); $verifyApps = @()   # DEPLOY-3 v2: every component read back healthy before this job moves itself (2d below)
try {
    $all  = Get-PimAcaJobs -SubscriptionId $sub -ResourceGroup $rg
    # ROLL-RACE-1 (SUP-2026-00612, a ring-2 install, 2026-11-16): the support-consent step of THIS run creates and removes its
    # own one-time job (Get-PimSupportConsentJobName). Listed here between its create and its remove, the roll PATCHed it, got
    # 404 once the step had removed it, and reported "still on the previous build" for a job that no longer existed. The
    # updater's own one-time job is never rolled (it is built from the current image each time it is created).
    $rollExclude = @($tickJob, $selfJob)
    if (Get-Command Get-PimSupportConsentJobName -ErrorAction SilentlyContinue) { $rollExclude += (Get-PimSupportConsentJobName) } else { $rollExclude += 'caj-pim-supportconsent' }
    # SHARED-IMAGE-JOB-ADOPT-1: the shared image-update job has its own step (2e-iu: never while it runs, read back, its settings with it)
    if ($script:PimIuAdopt) { $rollExclude += (Get-PimIuDefaultJobName) }
    $plan = Get-PimAcaJobRollPlan -Jobs $all -TargetImage $targetImg -Exclude $rollExclude
    foreach ($s in @($plan.skip)) { Say "  skipping $($s.name): $($s.reason)" 'DarkGray' }
    $eaEngines = @($all | Where-Object { Test-PimJobRunsEngine -Job $_ -TickJob $tickJob } | ForEach-Object { "$($_.name)" })
    foreach ($r in @($plan.roll)) {
        if ($eaHold -and $eaEngines -contains "$($r.name)" -and -not (Test-PimAcaRollNoop -From "$($r.from)" -TargetImage "$targetImg")) { $jobFailed += $r.name; Say "  $($r.name) NOT rolled: $eaHold" 'Yellow'; continue }   # 3.1.97, as the tick job
        $verifyJobs += "$($r.name)"
        # 100.61 (live 2026-10-11): the as-built converge (2e, above) already moved caj-pim-asbuilt to the target image THIS run;
        # PATCHing it again seconds later was refused 409 ContainerAppsJobOperationInProgress and reported the job as still on
        # the previous build. It is on the target -- counted, not written twice.
        if (Test-PimAsBuiltRollSkip -JobName "$($r.name)" -ConvergedImage "$script:PimAsBuiltJobImageThisRun" -TargetImage "$targetImg") {
            Say "  $($r.name): already moved to $targetImg by the as-built converge this run -- not written again" 'DarkGray'
            $discovered++
            continue
        }
        # 2026-10-24 (SUP-2026-00307): a job already on the target is counted, never PATCHed again (Test-PimAcaRollNoop).
        if (Test-PimAcaRollNoop -From "$($r.from)" -TargetImage "$targetImg" -State "$($r.state)") {
            Say "  $($r.name): already on $targetImg -- nothing to roll" 'DarkGray'
            $discovered++
            continue
        }
        try {
            Say "rolling $($r.name) (same image as the Manager)"
            # A job still provisioning a write from earlier in this run answers 409 OperationInProgress: wait it out (bounded,
            # Invoke-PimArmBusyRetry -- the GET inside Set-PimAcaJobImage is repeated on each attempt), never a failed update.
            [void](Invoke-PimArmBusyRetry -NetworkWaits @(5, 15, 30) -Write { Set-PimAcaJobImage -SubscriptionId $sub -ResourceGroup $rg -Name $r.name -Image $targetImg -CodeVersion $iuWriteCode })
            $discovered++
        } catch {
            # ROLL-RACE-1: a job that was listed and is GONE now (404 ContainerAppsJobNotFound) was removed meanwhile -- there is
            # nothing left on the previous build; counted as gone, never as "not rolled".
            if ("$($_.Exception.Message)" -match '(?i)HTTP 404|ContainerAppsJobNotFound') { Say "  $($r.name): removed while this run was rolling -- nothing to roll" 'DarkGray' }
            else { $jobFailed += $r.name; Say "  $($r.name) NOT rolled: $($_.Exception.Message)" 'Yellow' }
        }
    }
} catch {
    # 🪤 Enumeration failing is NOT "there was nothing else". Saying so is the difference between a
    # quiet log that means "nothing to do" and one that means "I could not look".
    $jobFailed += '<job enumeration>'
    Say "  could not enumerate the jobs in $rg -- only the NAMED jobs were rolled: $($_.Exception.Message)" 'Yellow'
}
# OPEN-06: the database job's version for setupSteps 'db-job' is READ BACK after the roll above (the converge step read it
# before the roll). An ARM GET only; nothing is written or started. Never fails the update.
try {
    if ($script:PimDbInitResult -and [bool]$script:PimDbInitResult.present -and -not [bool]$script:PimDbInitResult.onVersion -and "$($script:PimDbInitResult.jobName)".Trim()) {
        $dbBack = Invoke-PimArm -Method GET -Path "/subscriptions/$sub/resourceGroups/$rg/providers/Microsoft.App/jobs/$($script:PimDbInitResult.jobName)?api-version=2025-01-01"
        $script:PimDbInitResult = Update-PimDbInitResultImage -Result $script:PimDbInitResult -Job $dbBack
        if ($script:PimSetupFacts) {
            $dbF = Get-PimSetupStepDbJobFacts -DbInitResult $script:PimDbInitResult
            $script:PimSetupFacts['dbJob'] = $dbF.dbJob; $script:PimSetupFacts['dbJobDetail'] = (ConvertTo-PimSetupStepDetail -Text $dbF.dbJobDetail)
        }
        Say "database job after the roll: $($script:PimDbInitResult.state) -- $($script:PimDbInitResult.detail)" 'DarkGray'
    }
} catch { Say "  database job version not read back after the roll: $($_.Exception.Message)" 'Yellow' }

# ---- 2c. 2026-10-02 -- every other CONTAINER APP that runs the same image ------------------------
# The access request broker (ca-pim-rfa) is an app on the Manager's image; only the Manager was rolled by name, so the
# broker stayed behind (internal: 2.4.478 while ring 1 ran 2.4.481). Same rule as the jobs (Get-PimAcaJobRollPlan:
# same REPOSITORY, single container), the Manager excluded -- it was rolled above, with its health gate.
try {
    $apps = Get-PimAcaApps -SubscriptionId $sub -ResourceGroup $rg
    $aplan = Get-PimAcaJobRollPlan -Jobs $apps -TargetImage $targetImg -Exclude @($managerApp)
    foreach ($s in @($aplan.skip | Where-Object { $_.reason -ne 'rolled separately' })) { Say "  skipping app $($s.name): $($s.reason)" 'DarkGray' }
    foreach ($r in @($aplan.roll)) {
        $verifyApps += "$($r.name)"
        if (Test-PimAcaRollNoop -From "$($r.from)" -TargetImage "$targetImg" -State "$($r.state)") {
            Say "  app $($r.name): already on $targetImg -- nothing to roll" 'DarkGray'
            $discovered++
            continue
        }
        try {
            Say "rolling app $($r.name) (same image as the Manager)"
            # 2.4.649 (live 2026-10-18, internal: "GET .../ca-pim-rfa -> HTTP 0 : Cannot assign requested address" made a healthy
            # update report "still on the previous build"): a busy app is waited out and a request that never reached ARM is asked
            # again (the image PATCH is idempotent), as for the jobs above.
            [void](Invoke-PimArmBusyRetry -NetworkWaits @(5, 15, 30) -Write { Set-PimAcaAppImage -SubscriptionId $sub -ResourceGroup $rg -Name $r.name -Image $targetImg -CodeVersion $iuWriteCode })
            $discovered++
        } catch { $jobFailed += $r.name; Say "  app $($r.name) NOT rolled: $($_.Exception.Message)" 'Yellow' }
    }
} catch {
    $jobFailed += '<app enumeration>'
    Say "  could not enumerate the container apps in $rg -- only the Manager was rolled: $($_.Exception.Message)" 'Yellow'
}

# ---- 2d. DEPLOY-3 v2 -- VERIFIED, not only accepted ------------------------------------------------
# 3.1.93 review A1: ARM accepting an image write is not a healthy component (the request app's new revision can fail to start).
# Every job and app rolled above is read back; one that is not proven healthy on the new image counts as NOT rolled, by name.
$verifyWhy = @()
$notVerified = @(Get-PimAcaNotVerified -SubscriptionId $sub -ResourceGroup $rg -TargetImage $targetImg -Jobs @($verifyJobs | Where-Object { $_ -notin $jobFailed }) -Apps @($verifyApps | Where-Object { $_ -notin $jobFailed }))
foreach ($nv in $notVerified) { $jobFailed += $nv.name; $verifyWhy += "$($nv.name) $($nv.why)"; Say "  $($nv.name) NOT verified on the new build: $($nv.why)" 'Yellow' }
# UPDATE-REALLY-SERVES-1: the steps after the roll write the Manager app too (its size, sign-in, secrets), and each write is a new version
$mgrServes = Wait-PimAcaRevisionReady -SubscriptionId $sub -ResourceGroup $rg -Name $managerApp -Image $targetImg -ContainerName "$container" -OrServes $(if ("$($roll['settingsNotTaken'])") { $targetImg } else { '' })
if (-not $mgrServes.ready) { $jobFailed += $managerApp; $verifyWhy += "$managerApp $($mgrServes.detail)"; Say "  $managerApp NOT verified on the new build: $($mgrServes.detail)" 'Yellow' }
if (-not $notVerified.Count) { Say "  read back: every other job and app runs $targetImg and is healthy" 'DarkGray' }
Set-PimUpdaterRunPoint -At 'the other jobs are read back'
# DEPLOY-3 (Invardia ruling 2026-12-17): the shared image job moves BEFORE this job stamps itself -- step 2e-iu below (moved AND read back).

# ---- 2e-iu. SHARED-IMAGE-JOB-ADOPT-1 + DEPLOY-3 v2 (clarified 2026-12-17) -- THE TAGS AND THE SHARED JOB, BEFORE THIS JOB ---------
# invardia-image / invardia-code-version on every resource, from the image each one runs NOW (one left on the previous build keeps
# the previous code version; this job's own go out with its own image, in step 3) -- and caj-pim-image-patch moved to the new image
# and read back like every other component. Not moved = named and reported below; this job still moves itself.
$iuComp = Invoke-PimUpdaterSharedImageComponent -TargetImage $targetImg -CodeVersion $iuWriteCode
# DEPLOY-3 (Invardia ruling 2026-12-17, kept from the vault range): a shared image job that did NOT roll is said here and reported
# through its own heartbeat fields (the shared step's state); it never blocks this job's own stamp. A job that RUNS right now is
# not a failure: this job waits for it (step 3).
if ($iuComp.failed) { Say "  $($iuComp.job) NOT verified on the new build: $($iuComp.failed) -- reported; $selfJob still moves its own image" 'Yellow' }

# ---- 3. itself, LAST --------------------------------------------------------------------------
# DEPLOY-3 (framework, clarified 2026-12-14): the updater sets its own image for its NEXT execution only as the LAST step,
# after EVERY other component was rolled and verified. A component that did not roll (tick, a discovered job or app, a
# failed enumeration) = this job keeps its previous image; the run then ends 'failed' naming that component (below).
if ($selfJob -and @($jobFailed).Count) {
    Say "NOT stamping $selfJob -- these did not roll: $($jobFailed -join ', '). It keeps its previous image (itself only after every other component)." 'Yellow'
}
elseif ($selfJob) {
    try {
        # DEPLOY-3 v2: the shared image-update job works right now, so it is not on the new build yet -- this job waits for it
        if ($iuComp.waits) { throw "$($iuComp.waits)" }
        # 🔴 §56.5 -- RECORD WHAT KNOWN-GOOD MEANS, BEFORE MOVING OFF IT.
        # The image this job is running RIGHT NOW has just carried a whole update to completion:
        # it fetched, built, rolled the Manager, and passed the health gate. That is the strongest
        # possible evidence an image can produce about itself, and it is only available here, at
        # the end of a successful run, one line before the job abandons it.
        # 🪤 The Manager health gate does NOT prove the updater works -- they are different entry
        # points in the same image (2.4.296-2.4.301 booted the Manager fine and broke the updater).
        # So the image being adopted below is UNPROVEN as an updater, and the watchdog's repair
        # needs the image to go back to when it turns out not to run.
        $selfNow = ''
        try {
            $selfJobObj = Invoke-PimArm -Method GET -ApiVersion $script:PimAcaApi `
                            -Path "/subscriptions/$sub/resourceGroups/$rg/providers/Microsoft.App/jobs/$selfJob"
            $sc = @($selfJobObj.properties.template.containers)
            if ($sc.Count -eq 1) { $selfNow = "$($sc[0].image)" }
        } catch { }
        # §56.5 last-known-good + §95.4 the Invardia sequence this environment APPLIED (a lower one is refused from now on --
        # no replay). 2026-10-09: PER RING -- PIM_UPDATE_INVARDIA_SEQ_R<ring> is the watermark this ring's next pull is
        # checked against; the legacy pair (PIM_UPDATE_INVARDIA_SEQ + PIM_UPDATE_INVARDIA_SEQ_RING) is written beside it, so
        # the single value always says which ring it belongs to (an older updater image still reads the value).
        # 🔴 100.50 (live 2026-10-10, every ring-1 run): these were FOUR back-to-back PATCHes of this job, and every PATCH
        # starts a provisioning operation -- the next one was refused "HTTP 409 ContainerAppsJobOperationInProgress", so the
        # watermark was never (fully) written: "could not record the applied Invardia sequence". Now ONE PATCH carries all
        # of them (Get-PimUpdaterSelfRecordWrites -> Set-PimAcaJobEnvValues, which waits out a busy job and reads back).
        $selfRec = Get-PimUpdaterSelfRecordWrites -SelfImageNow $selfNow -TargetImage $targetImg -Ring $ring `
                       -Sequence $script:PimInvardiaSequence -AppliedSequence $script:PimInvardiaApplied -Kind $(if ($updSource -eq 'invardia-community') { 'community' } else { 'code' }) `
                       -SelfCodeVersion $(if ($script:PimIuAdopt) { try { [IO.File]::ReadAllText((Join-Path $solRoot 'VERSION')).Trim() } catch { '' } } else { $null })   # this run's own code = the code of the image it started from
        $seqVar = $selfRec.variable
        if ($selfRec.writes.Count) {
            try {
                [void](Set-PimAcaJobEnvValues -SubscriptionId $sub -ResourceGroup $rg -JobName $selfJob -Values $selfRec.writes)
                if ($selfRec.lastGood) { Say "  recorded last-known-good updater image: $selfNow" 'DarkGray' }
                if ($selfRec.sequence) { Say "  recorded the applied Invardia sequence for ring $ring`: $($script:PimInvardiaSequence) ($seqVar)" 'DarkGray' }
            } catch {
                if ($selfRec.lastGood) { Say "  could not record the last-known-good image: $($_.Exception.Message)" 'Yellow' }
                if ($selfRec.sequence) { Say "  could not record the applied Invardia sequence (the same release is simply seen again next run): $($_.Exception.Message)" 'Yellow' }
            }
        }
        Say "stamping $selfJob (takes effect on the NEXT run, by design)"
        # 🔴 B8 (2026-09-10) -- AN ARM OPERATION ALREADY IN FLIGHT IS A WAIT, NOT A FAILURE.
        # A customer environment's SUCCESSFUL update ended:
        #     update job not stamped: PATCH ... -> HTTP 409 : ContainerAppsJobOperationInProgress
        #     NOT FULLY UPDATED -- these are still on the previous build: ca-pim-update
        # The Manager had already rolled and was healthy. Only this job's stamp of ITSELF lost a
        # race with another ARM operation on the same resource -- most often the roll we just did.
        # 🪤 §53.4 gave the build-host-side pin advance exactly this bounded backoff and this reasoning.
        # The cloud copy never got it: one defect, two implementations, one of them fixed. That is
        # the split-brain shape this audit keeps finding, so the wait lives here too rather than
        # being "the same idea" written once somewhere neither path loads.
        $stamped = $false; $lastErr = ''
        foreach ($wait in @(0, 10, 20, 40, 60)) {
            if ($wait) { Say "  an operation is still in flight -- retrying in ${wait}s" 'DarkGray'; Start-Sleep -Seconds $wait }
            try {
                [void](Set-PimAcaJobImage -SubscriptionId $sub -ResourceGroup $rg -Name $selfJob -Image $targetImg -ContainerName $jobContainer -CodeVersion $iuWriteCode)
                $stamped = $true; break
            } catch {
                $lastErr = "$($_.Exception.Message)"
                # Only the in-flight case is worth waiting out. Anything else is a real failure and
                # retrying it just delays the report by two minutes.
                if ($lastErr -notmatch '(?i)OperationInProgress|active provisioning operation|\b409\b') { break }
            }
        }
        if (-not $stamped) { throw $lastErr }
        # DEPLOY-3: READ BACK -- the job must now name the target image; anything else is a failed self-update (kept below as
        # deferred: the PATCH did not land, so the job still starts from its previous image).
        # 3.1.93 review A5: one failed / stale read right after the write is asked again before it counts as 'did not land'
        $selfBack = ''
        foreach ($sbWait in @(0, 5, 15)) {
        if ($sbWait) { Start-Sleep -Seconds $sbWait }
        try {
            $selfBackObj = Invoke-PimArm -Method GET -ApiVersion $script:PimAcaApi -Path "/subscriptions/$sub/resourceGroups/$rg/providers/Microsoft.App/jobs/$selfJob"
            $selfBackC = @($selfBackObj.properties.template.containers)
            $selfBackT = if ("$jobContainer".Trim()) { @($selfBackC | Where-Object { "$($_.name)" -eq "$jobContainer".Trim() }) | Select-Object -First 1 } elseif ($selfBackC.Count -eq 1) { $selfBackC[0] } else { $null }
            if ($selfBackT) { $selfBack = "$($selfBackT.image)" }
        } catch { $selfBack = '' }
        if ($selfBack -eq $targetImg) { break }
        }
        if ($selfBack -ne $targetImg) { throw "read back: $selfJob names '$(if ($selfBack) { $selfBack } else { 'nothing readable' })', not $targetImg" }
        Say "  read back: $selfJob starts its next run from $targetImg" 'DarkGray'
        $selfImageBefore = $selfNow; $selfStamped = $true
    } catch {
        # 🔑 AND IT MUST NOT CALL A ROLLED ENVIRONMENT "FAILED".
        # This stamp only decides which image the NEXT run of this job starts from; the update that
        # just completed is unaffected by it. Reporting the whole execution as Failed sent an
        # operator to investigate an environment that had updated correctly and was healthy -- and
        # taught them to distrust a red result, which is the expensive part.
        # The job stays on its current image and will re-stamp on its next run, so this is
        # self-correcting; it is reported as a deferred item, loudly, and does NOT set the exit code.
        $selfStampDeferred = "$($_.Exception.Message)"
        Say "  NOTE: $selfJob could not stamp ITSELF this run: $selfStampDeferred" 'Yellow'
        # DEPLOY-3 (Invardia 2026-12-14): "reported" = visible to Invardia, not only this log -- one warning on this run
        # (UPDATE-SELF-STAMP-DEFERRED, pim-upd-0111, no ticket); the outcome stays ok. Never fails the update.
        try {
            $ssCs = "$(Get-PimUpdaterStoreCsHealed)"
            if ($ssCs.Trim()) {
                $ssPart = 'self.' + ("$((Split-PimImageReference -Image $targetImg).tag)" -replace '[^a-z0-9.-]', '-')
                $ssRep = Register-PimTrustStaleReport -Job (Get-PimRollHungFixJob) -Part $ssPart -Code 'UPDATE-SELF-STAMP-DEFERRED' -SinceUtc $script:PimUpdateStartedUtc.ToString('o') -GetSetting { param($n) Get-PimSqlSettingRaw -ConnectionString $ssCs -Name $n } -SetSetting { param($n, $v) Set-PimSqlSetting -ConnectionString $ssCs -Name $n -ValueJson (ConvertTo-Json -InputObject $v -Depth 6 -Compress) }
                Say "        reported to Invardia as a warning on this run (pim-upd-0111): $(if ($ssRep.registered) { 'registered' } else { "not registered -- $($ssRep.reason)" })" 'DarkGray'
            }
        } catch { Say "        could not register the report (the update is unaffected): $($_.Exception.Message)" 'DarkGray' }
        Say "        The environment DID update and is healthy. This job stays on its current image" 'Yellow'
        Say "        and re-stamps on its next run -- no action needed." 'Yellow'
    }
}

if ($script:PimIuKeep) { $roll.to = $script:PimIuKeepVersion }   # the version the run record names: an image by digest names none
Say "done: $($roll.from) -> $($roll.to) (healthy=$($roll.healthy)); jobs rolled by discovery: $discovered" 'Green'
# WEB-TRIM-1 (step 2h): AFTER the roll -- the Manager reached a healthy revision (an unhealthy roll exited above) and the jobs
# and this job were rolled; before the outcome, so the run record carries what was removed / reported. Never fails the run.
Invoke-PimUpdaterWebTrimStep -When 'after the roll'
if ($jobFailed.Count) {
    Say "NOT FULLY UPDATED -- these are still on the previous build: $($jobFailed -join ', ')" 'Red'
    Send-PimUpdateOutcome -Action 'rolled' -Outcome 'failed' -PartialRoll -ToVersion "$($roll.to)" -ErrorText "still on the previous build: $($jobFailed -join ', ')$(if ($iuComp.failed) { ", $($iuComp.job)" })$(if ($verifyWhy.Count) { " -- not verified: $($verifyWhy -join '; ')" })"
    exit 1
}
# UPDATE-REALLY-SERVES-1: the last look before this run says "good" (the trim above can write the Manager app once more)
$mgrServes = Wait-PimAcaRevisionReady -SubscriptionId $sub -ResourceGroup $rg -Name $managerApp -Image $targetImg -ContainerName "$container" -OrServes $(if ("$($roll['settingsNotTaken'])") { $targetImg } else { '' })
if (-not $mgrServes.ready) {
    Say "NOT GOOD YET -- ${managerApp}: $($mgrServes.detail)" 'Red'
    Send-PimUpdateOutcome -Action 'rolled' -Outcome 'failed' -PartialRoll -ToVersion "$($roll.to)" -ErrorText "still on the previous build: $managerApp -- not verified: $($mgrServes.detail)"
    exit 1
}
Say "versions in Azure: newest '$($mgrServes.latest)', ready '$($mgrServes.latestReady)'" 'DarkGray'
# B8: a deferred SELF-stamp is reported, but it is not a failed update -- see the block above.
if ("$selfStampDeferred".Trim()) {
    Say "UPDATED. One deferred item: this job re-stamps itself on its next run." 'Yellow'
}
# 🔑 THE SUCCESS RECORD IS THE ONE THAT ANSWERS "is this customer stuck?". A fleet view built only
# from failures cannot distinguish an environment that is healthy and current from one whose job
# stopped running altogether -- both are simply absent from it. The last SUCCESS timestamp is the
# signal; that is why 'ok' is reported as loudly as 'failed'.
# 📌 A deferred self-stamp (B8) is still an OK outcome: the environment rolled and is healthy.
# OPEN-13: health = the Manager reached a healthy running revision (checked by the roll) and every job is on the new build.
Set-PimUpdTrackStage -Stage 'health' -Message "$(Get-PimUpdaterHealthText -Component $iuComp -SelfDeferred $selfStampDeferred) (newest version $($mgrServes.latest), ready version $($mgrServes.latestReady))"
if ($iuComp.failed) { Say "UPDATED, except $($iuComp.job): not on the new build yet ($($iuComp.failed)) -- the 15-minute check tries again." 'Yellow' }
# SHARED-IMAGE-JOB-ADOPT-1: the marker stays on through the clean-ups below (the shared job writes the same apps and registry)
$iuTagsLate = [bool]$script:PimIuPhaseHold; $script:PimIuPhaseHold = $true
Send-PimUpdateOutcome -Action 'rolled' -Outcome 'ok' -ToVersion "$($roll.to)"

# ---- 3b. IMAGE-PRUNE (framework IMAGE-PATCH-1, owner 2026-11-12) -- THE INSTALL'S OWN REGISTRY KEEPS CURRENT + PREVIOUS -----
# Only HERE: after the ok outcome of a roll whose every job is on the new build (the failure paths above exit first), and
# only when the Manager READS BACK on the target image now. Only the install's own registry (the Manager image's login
# server), only PIM's repositories; the live images of every app and job are re-read right before anything is deleted.
# engine/_shared/PIM-RegistryPrune.ps1 has the rules. NEVER changes the outcome or the exit code.
try {
    $prMgrImg = ''
    try { $prApp = Get-PimAcaApp -SubscriptionId $sub -ResourceGroup $rg -Name $managerApp; $prMgrImg = "$(Get-PimAcaAppImage -App $prApp -ContainerName $container)" } catch { $prMgrImg = '' }
    $prDue = Test-PimRegistryPruneDue -Outcome 'ok' -Healthy $roll.healthy -Held ("$($env:PIM_UPDATE_HOLD)".Trim() -eq '1') `
                -ManagerImage $prMgrImg -TargetImage $targetImg -JobsNotRolled $jobFailed -Disable "$($env:PIM_UPDATE_NO_PRUNE)" -Switch (Get-PimRegistryPruneSwitchValue)
    # SHARED-IMAGE-JOB-ADOPT-1: nothing was released here (the install keeps the image the shared job put on), and that job cleans the
    # registry itself after each image it proved -- this clean-up reads releases by their version tag, which such an image has not
    if ($prDue.due -and $script:PimIuKeep) { Say 'registry: not pruned -- the running image is the shared image update''s, which cleans up after its own swaps' 'DarkGray' }
    elseif (-not $prDue.due) { Say "registry: not pruned -- $($prDue.reason)" 'DarkGray' }
    else {
        $prRef = Split-PimImageReference -Image $targetImg
        $prLs = "$($prRef.loginServer)"
        # The image this run started on (it is still running). PIM_UPDATE_LAST_GOOD is read from the job's CURRENT setting by
        # Get-PimRegistryLiveImages -- this process's copy is the value from before this run re-recorded it (3.1.15).
        $prKeepExtra = @(@{ image = "$selfImageBefore"; by = "$selfJob (the image this update run started on)" }) | Where-Object { "$($_.image)".Trim() }
        # IMAGE-PRUNE CONTRACT point 2: the previous release = what ran before the roll (0c) + the durable release record of
        # the last update (pim.Settings 'ImageReleaseRecord'). The pre-roll read is REQUIRED: it failed (or found nothing) =
        # $null = nothing deleted, whatever the stored record holds (stability first, owner 2026-11-12).
        # 3.1.72 review C4 (owner 2026-11-16: "we agreed NOT to keep 1 previous, only the current"): that record only GATES the
        # prune -- nothing is kept because it is "the previous release" (⛔ SUPERSEDED: "both kept"). What keeps an older image
        # is only that something RUNS it or may start it: PIM_UPDATE_LAST_GOOD (the image this run started from, a restore's
        # fallback) is a live setting, and $prKeepExtra above names the same image -- nothing else.
        $prStored = $null
        if ("$csUpd".Trim()) { try { $prRaw = Get-PimSqlSettingRaw -ConnectionString $csUpd -Name 'ImageReleaseRecord'; if ("$prRaw".Trim()) { $prStored = "$prRaw" | ConvertFrom-Json; if ($prStored -is [string]) { $prStored = $prStored | ConvertFrom-Json } } } catch { $prStored = $null } }
        # SEC-LANE-1 (owner 2026-11-14: "when swap works we remove old" -- an old image is Defender noise; framework IMAGE-PRUNE
        # amendment: "works" = a job has SUCCEEDED on the new image): an IMAGE-ONLY swap keeps the previous release as its
        # rollback point only until the swap is PROVEN. Proven = this run is the NEW updater (the follow-up), the Manager reads
        # back healthy on the target, the release record says the target was reached from its own base
        # (Get-PimImageOnlyUpdateDecision), AND another PIM job execution has SUCCEEDED on the target image (waited for, at most
        # 10 minutes: the engine's tick runs every few minutes). Then the last-known-good moves to the target and only
        # the CURRENT release is kept. Not proven in time = the previous release is kept (said). A full release keeps both.
        # 3.1.72 review C4: ⛔ SUPERSEDED "the previous release is kept / stays as the rollback point" / "a full release keeps
        # both" -- the old image stays ONLY because PIM_UPDATE_LAST_GOOD (the image the run started from) still names it and is
        # live; once the swap is proven, PIM_UPDATE_LAST_GOOD moves to the target and nothing keeps the old image.
        $prProven = $false
        try {
            if ($prStored -and "$($prStored.version)" -eq "$($prRef.tag)" -and "$selfImageBefore" -eq "$targetImg" -and $roll.healthy -and
                [bool](Get-PimImageOnlyUpdateDecision -RunningVersion "$($prStored.previous.version)" -TargetVersion "$($prRef.tag)").imageOnly) {
                $prOwnExec = "$([Environment]::GetEnvironmentVariable('CONTAINER_APP_JOB_EXECUTION_NAME'))"
                $prOkJob = ''
                for ($prTry = 0; $prTry -le 10 -and -not $prOkJob; $prTry++) {
                    if ($prTry) { Start-Sleep -Seconds 60 }
                    foreach ($prJ in @(Invoke-PimArm -Method GET -Path "/subscriptions/$sub/resourceGroups/$rg/providers/Microsoft.App/jobs" -ApiVersion $script:PimAcaApi -All)) {
                        foreach ($prX in @(Invoke-PimArm -Method GET -Path "$($prJ.id)/executions" -ApiVersion $script:PimAcaApi -All)) {
                            if ("$($prX.name)" -eq $prOwnExec -or "$($prX.properties.status)" -ne 'Succeeded') { continue }
                            if (@($prX.properties.template.containers | Where-Object { "$($_.image)" -eq "$targetImg" }).Count) { $prOkJob = "$($prJ.name) execution $($prX.name)"; break }
                        }
                        if ($prOkJob) { break }
                    }
                }
                if ($prOkJob) { $prProven = $true; Say "registry: a job SUCCEEDED on $($prRef.tag) ($prOkJob)" 'DarkGray' }
                else { Say "registry: no PIM job has succeeded on $($prRef.tag) yet (waited 10 min) -- PIM_UPDATE_LAST_GOOD (the image this run started from) still names the old image, so it stays live" 'Yellow' }
            }
        } catch { $prProven = $false; Say "registry: the image-only proof could not be read ($((("$($_.Exception.Message)") -split "`n")[0])) -- PIM_UPDATE_LAST_GOOD (the image this run started from) still names the old image, so it stays live" 'Yellow' }
        if ($prProven) {
            try {
                $prLg = [ordered]@{ PIM_UPDATE_LAST_GOOD = "$targetImg" }
                if ($script:PimIuAdopt) { $prLg['PIM_UPDATE_LAST_GOOD_CODE'] = $(if ($iuWriteCode) { $iuWriteCode } else { 'unknown' }) }
                [void](Set-PimAcaJobEnvValues -SubscriptionId $sub -ResourceGroup $rg -JobName $selfJob -Values $prLg)
                Say "registry: the image-only swap to $($prRef.tag) is proven (the new updater runs, the Manager is healthy) -- PIM_UPDATE_LAST_GOOD now names $($prRef.tag), so nothing keeps the previous release $($prStored.previous.version); only $($prRef.tag) is kept" 'Cyan'
            } catch { $prProven = $false; Say "registry: the last-known-good image could not be moved to $($prRef.tag) ($((("$($_.Exception.Message)") -split "`n")[0])) -- PIM_UPDATE_LAST_GOOD still names the old image (the image this run started from), so it stays live" 'Yellow' }
        }
        $prPrev = $null
        if ($null -ne $prPreRoll -and @($prPreRoll).Count) {
            $prPrev = @($prPreRoll)
            if ($prStored -and @($prStored.images).Count -and -not $prProven) { $prPrev += @(@($prStored.images) | ForEach-Object { @{ image = "$_"; by = "release record $($prStored.version)" } }) }
            if ($prProven -and $prStored -and @($prStored.images).Count) {
                # the release record of the swap itself = the target's own images (the current release): kept, never the previous
                $prPrev += @(@($prStored.images) | Where-Object { "$_" -like "*:$($prRef.tag)" -or "$_" -like "*:$($prRef.tag)@*" } | ForEach-Object { @{ image = "$_"; by = "release record $($prStored.version)" } })
            }
            $prPrev = @(@($prPrev) + @($prKeepExtra))
        }
        $prNowImgs = @()
        $prLive = {
            # every app + job (Get-PimAcaApps / Get-PimAcaJobs shape) + the active revisions of a multi-revision app
            $prRes = @(Get-PimRegistryPruneResources -SubscriptionId $sub -ResourceGroup $rg -ApiVersion $script:PimAcaApi)
            # 3.1.72 review R9: -CurrentVersion also keeps a PIM_UPDATE_TARGET_IMAGE pinned to a NEWER version (pin = $true)
            @(Get-PimRegistryLiveImages -Resources $prRes -LoginServer $prLs -WithSource -CurrentVersion "$($prRef.tag)") + @($prKeepExtra)
        }
        # point 4: beat at least once a minute while the clean-up runs (the process beat every 45 s + a line at registry calls)
        Set-PimBeatStep 'image-prune'; [void](Set-PimBeatPeriod -Seconds 45)
        $prBeatExec = "$([Environment]::GetEnvironmentVariable('CONTAINER_APP_JOB_EXECUTION_NAME'))"; $prBeatStart = [datetime]::UtcNow
        $prArgs = @{
            LoginServer = $prLs; ManagerRepository = "$($prRef.repository)"; TargetVersion = "$($prRef.tag)"
            # SECURE-WEB-1 LEFTOVER CLEANUP (2026-11-19): the retired sign-in front's stored images go (RetiredRepositories)
            RetiredRepositories = @(Get-PimRegistryRetiredRepositories); PlanOnly = ("$($env:PIM_UPDATE_PRUNE_PLAN)".Trim() -eq '1')
            ReadLiveImages = $prLive; PreviousImages = $prPrev; RequirePreviousRecord = $true
            # point 3: the registry must sit in THIS install's own resource group (ARM read by login server)
            OwnRegistry = { param($ls) [bool](@(Invoke-PimArm -Path "/subscriptions/$sub/resourceGroups/$rg/providers/Microsoft.ContainerRegistry/registries" -ApiVersion '2023-07-01' -All) | Where-Object { "$($_.properties.loginServer)" -ieq "$ls" }) }
            # point 5: the release record BEFORE the first delete (the previous release of the NEXT update)
            ReleaseRecord = {
                if (-not "$csUpd".Trim()) { throw 'no database connection for the release record' }
                $prNowImgs = @(& $prLive | Where-Object { -not ($_ -is [hashtable] -and $_['pin']) } | ForEach-Object { if ($_ -is [hashtable]) { "$($_.image)" } else { "$_" } } | Where-Object { "$_".Trim() } | Select-Object -Unique)
                $rel = [ordered]@{ schema = 1; version = "$($prRef.tag)"; atUtc = [datetime]::UtcNow.ToString('o'); images = @($prNowImgs)
                                   previous = [ordered]@{ version = "$($script:PimRunningVersion)"; images = @(@($prPreRoll) | ForEach-Object { "$($_.image)" } | Where-Object { "$_".Trim() } | Select-Object -Unique) } }
                Set-PimSqlSetting -ConnectionString $csUpd -Name 'ImageReleaseRecord' -ValueJson (ConvertTo-Json -InputObject $rel -Depth 5 -Compress)
            }
            # point 5: every line at once, and the running totals into the update record
            Log = { param($l) Say "  $l" $(if ("$l" -like 'WARNING*') { 'Yellow' } else { 'DarkGray' }) }
            Progress = { param($st) if ("$csUpd".Trim()) { try { $st['atUtc'] = [datetime]::UtcNow.ToString('o'); $st['version'] = "$($prRef.tag)"; Set-PimSqlSetting -ConnectionString $csUpd -Name 'RegistryPrune' -ValueJson (ConvertTo-Json -InputObject $st -Depth 4 -Compress) } catch { } } }
            Beat = { Write-Host (Format-PimBeatLine -Execution $prBeatExec -Step 'image-prune' -UpMinutes ([int][Math]::Floor(([datetime]::UtcNow - $prBeatStart).TotalMinutes))) }
        }
        # SHARED-IMAGE-JOB-ADOPT-1: never while the shared job is in any unfinished step (its build and its rollback anchors are tags
        # nothing runs yet) -- its phase is read again right before the deletes; not readable = nothing deleted
        if ($script:PimIuAdopt) {
            $prArgs['Hold'] = {
                $phJob = $null
                try { $phJob = Invoke-PimArm -Method GET -ApiVersion $script:PimAcaApi -Path (Get-PimIuResourceId -SubscriptionId $sub -ResourceGroup $rg -Kind job -Name (Get-PimIuDefaultJobName)) }
                catch { if ("$($_.Exception.Message)" -notmatch '(?i)HTTP 404|NotFound') { throw } }
                if ($script:PimIuAdopt) {
                    $phEx = $null
                    if (Get-PimIuPhaseKey -Job $phJob) { $phEx = @(Invoke-PimArm -Method GET -ApiVersion $script:PimAcaApi -Path "$(Get-PimIuResourceId -SubscriptionId $sub -ResourceGroup $rg -Kind job -Name (Get-PimIuDefaultJobName))/executions" -All | Where-Object { $_ }) }
                    $phU = Get-PimIuUnfinished -Job $phJob -Executions $phEx -Record $script:PimIuOld
                    if ($phU.stuck) { Say "registry: $($phU.why) for too long and it does not run -- the clean-up does not wait for it any more" 'Yellow' }
                    Get-PimIuPruneHold -Job $phJob -Executions $phEx -Record $script:PimIuOld
                }
            }
        }
        try { $prune = Invoke-PimRegistryPrune @prArgs }
        finally { Set-PimBeatStep '-'; [void](Set-PimBeatPeriod -Seconds 0) }
        Say $prune.line $(if ($prune.skipped) { 'Yellow' } elseif ($prune.warnings) { 'Yellow' } else { 'Cyan' })
        if ("$csUpd".Trim()) {
            try {
                $prRec = [ordered]@{ atUtc = [datetime]::UtcNow.ToString('o'); version = "$($prRef.tag)"; inProgress = $false; planOnly = [bool]$prune.planOnly; skipped = [bool]$prune.skipped
                                     kept = [int]$prune.kept; children = [int]$prune.children; locked = [int]$prune.locked; total = [int]$prune.total; deleted = [int]$prune.deleted
                                     failed = [int]$prune.failed; backlog = [int]$prune.backlog; warnings = [int]$prune.warnings; line = "$($prune.line)"; lines = @($prune.lines)
                                     repos = @(@($prune.repos) | ForEach-Object { [ordered]@{ repository = "$($_.repository)"; total = [int]$_.total; kept = [int]$_.kept; children = [int]$_.children; deleted = [int]$_.deleted; left = [int]$_.left; failed = [int]$_.failed; backlog = [int]$_.backlog; missing = @($_.missing).Count; reason = "$($_.reason)" } }) }
                Set-PimSqlSetting -ConnectionString $csUpd -Name 'RegistryPrune' -ValueJson (ConvertTo-Json -InputObject $prRec -Depth 5 -Compress)
            } catch { Say "  registry: the prune result was not recorded ($((("$($_.Exception.Message)") -split "`n")[0]))" 'DarkGray' }
            # point 5: the totals to Invardia -- UpdateState.imagePrune, which the heartbeat sends as Update.imagePrune
            # (ConvertTo-PimUplinkImagePrune maps it to Invardia's keys). This run's own record, read-modify-write, best effort.
            try {
                $prUs = Read-PimUpdateState -ConnectionString $csUpd
                if ($prUs -and $prUs -isnot [string]) {
                    $prUsH = [ordered]@{}; foreach ($pp in $prUs.PSObject.Properties) { $prUsH[$pp.Name] = $pp.Value }
                    $prUsH['imagePrune'] = [ordered]@{ done = [bool]($prune.ran -and -not $prune.skipped -and -not $prune.planOnly); deleted = [int]$prune.deleted
                                                       atUtc = [datetime]::UtcNow.ToString('o'); version = "$($prRef.tag)"; repos = @($prRec.repos) }
                    [void](Save-PimUpdateState -ConnectionString $csUpd -Record ([pscustomobject]$prUsH))
                }
            } catch { }
        }
    }
} catch { Say "registry: not pruned ($((("$($_.Exception.Message)") -split "`n")[0])) -- the update is not affected" 'Yellow' }
Save-PimUpdaterRunningImages   # SEC-LANE-1: what runs NOW, after the roll + the clean-up (best effort)
Save-PimUpdaterRevisions       # SEC-PATCH-PIPELINE-1 pt 6: the LAST step of the swap (normal + image-only): Single, ONE active revision at 100 %
# SHARED-IMAGE-JOB-ADOPT-1: the last write to the install's resources is done -- the marker goes, unless a code version tag is still
# to be written (then the next 15-minute check writes it and clears the marker)
if ($script:PimIuPhaseSet -and -not $iuTagsLate) {
    $script:PimIuPhaseSet = $false; $script:PimIuPhaseHold = $false
    try { $iuClr = Set-PimIuUpdaterPhase -SubscriptionId $sub -ResourceGroup $rg -JobName $selfJob -Phase 'idle'; Say "shared image update: mid-roll marker cleared -- $($iuClr.detail)" $(if ($iuClr.ok) { 'DarkGray' } else { 'Yellow' }) }
    catch { Say "shared image update: mid-roll marker not cleared ($((("$($_.Exception.Message)") -split "`n")[0])) -- the next check clears it" 'Yellow' }
}

# ---- 4. §71.44 -- ONE FOLLOW-UP RUN ON THE NEW UPDATER -------------------------------------------
# 🔴 This run was executed by the PREVIOUS updater image, so whatever the new release changed in the
# updater has not happened yet. Measured 2026-09-18: the 2.4.367 updater rolled three environments to
# 2.4.369, whose new ring record (§71.43) therefore never got written, and every Manager said
# "update ring: not recorded" until the next scheduled run. One follow-up on the NEW image does that
# work now: it finds the version already running (no build, no roll) and records/reports as the new
# release does. It can never chain -- its own image already equals the target (see the decision).
# AFTER the outcome above on purpose: the follow-up's record is then the latest one. Never changes the
# exit code -- a follow-up that could not start costs one night's delay, not a failed update.
$fu = Get-PimUpdaterFollowUpDecision -SelfImageBefore $selfImageBefore -TargetImage $targetImg `
        -Stamped $selfStamped -Disable "$($env:PIM_UPDATE_NO_FOLLOWUP)"
# UPDATE-WAY-BACK-1: never after going back. The updater of the version before can be one that does not know that note, and would install the broken version again at once
if ($script:PimWayBack) { $fu = @{ start = $false; reason = 'this run went back to the version before' } }
if ($fu.start) {
    Say "follow-up: $($fu.reason)" 'Cyan'
    $st = Start-PimAcaJobExecution -SubscriptionId $sub -ResourceGroup $rg -Name $selfJob
    if ($st.ok) { Say "follow-up: started $selfJob execution $($st.execution) on the new updater image" 'Cyan' }
    else {
        Say "  NOTE: the follow-up run could not be started: $($st.reason)" 'Yellow'
        Say "        The environment DID update and is healthy; the new updater runs at its next schedule instead." 'Yellow'
    }
} else { Say "follow-up: none ($($fu.reason))" 'DarkGray' }

# ---- 5. 3.1.72 K2 (framework UPLINK-SLOT-1: the post-update heartbeat never waits for its slot) -- THE LAST STEP --------------
# Normal AND image-only path (both end here; every failure exited above): when THIS run moved the Manager to a new image, ONE
# heartbeat goes now, through the uplink job's own code (engine/_shared/PIM-Uplink.ps1 Send-PimUplinkPostUpdateHeartbeat ->
# Invoke-PimUplinkJob -PostUpdate), named with the version the install now runs -- so Invardia sees it within minutes, not at
# the next hourly slot. Nothing rolled (the Manager already on the target: a quiet run, a follow-up run) = none. BOUNDED: it
# never changes the outcome or the exit code; any failure is one line. Loaded only here, after everything else of the run.
# UPDATE-NOW-FORCE-1 steps 3 + 4: after a FORCED update that rolled healthy -- the force's outcome 'updated' goes into
# UpdateNowState (the heartbeat below carries UpdatePending.force), and ONE full run is queued (full-reconcile, the Run-now
# queue the engine's next tick drains). Bounded: never changes the outcome or the exit code.
if ($script:PimUpdateForce -and $roll.rolled -and $roll.healthy) {
    $fuCs = $(if ("$csUpd".Trim()) { "$csUpd" } else { "$unCs" })
    if ("$fuCs".Trim()) {
        try {
            $fuSt = ConvertFrom-PimUpdateNowStored (Get-PimSqlSetting -ConnectionString $fuCs -Name (Get-PimUpdateNowStateName))
            if ($null -ne $fuSt -and $null -ne (Get-PimUpdateNowField $fuSt 'force')) {
                $fuSt.force | Add-Member -NotePropertyName outcome -NotePropertyValue 'updated' -Force
                Set-PimSqlSetting -ConnectionString $fuCs -Name (Get-PimUpdateNowStateName) -ValueJson (ConvertTo-Json -InputObject $fuSt -Depth 5 -Compress)
            }
        } catch { Say "force: the outcome could not be recorded ($((("$($_.Exception.Message)") -split "`n")[0])) -- the heartbeat's Update block still carries the version" 'DarkGray' }
        $fuRun = Add-PimUpdateNowFullRunTrigger -GetRaw { Get-PimSqlSettingRaw -ConnectionString $fuCs -Name 'SchedulerTriggers' } `
                     -SetIfUnchanged { param($n, $e) Set-PimSqlSettingIfUnchanged -ConnectionString $fuCs -Name 'SchedulerTriggers' -NewValueJson $n -ExpectedValueJson $e } -Reason 'forced update'
        if ($fuRun.ok) { $script:PimForceEmptied = 0 }
        Say "force: $($fuRun.line)" $(if ($fuRun.ok) { 'Cyan' } else { 'Yellow' })
    }
}
try {
    if (-not (Get-Command Get-PimUplinkPostUpdateDecision -ErrorAction SilentlyContinue)) { . (Join-Path $solRoot 'engine\_shared\PIM-Uplink.ps1') }
    $puDec = Get-PimUplinkPostUpdateDecision -ManagerRolled ([bool]$roll.rolled) -Healthy $roll.healthy
    if ($puDec.send) { [void](Send-PimUplinkPostUpdateHeartbeat -Version "$targetImg" -By 'updater' -Log { param($l) Say $l 'DarkGray' }) }
    else { Say "post-update heartbeat: none -- $($puDec.reason)" 'DarkGray' }
} catch { Say "post-update heartbeat: not sent -- $((("$($_.Exception.Message)") -split "`n")[0]) (the update is not affected)" 'DarkGray' }
Set-PimUpdaterRunPoint -At 'end'
exit 0
