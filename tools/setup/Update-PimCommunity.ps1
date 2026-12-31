<#
.SYNOPSIS
    Updates a PIM Manager installation by hand: it reads Invardia's signed release for this edition and ring, verifies it exactly as the in-cloud updater does, and only with -Apply downloads the release, checks its size and SHA-256, and deploys it with the parameters the last successful deploy saved.

.DESCRIPTION
    Two ways to update, the same for Pro and Community: the in-cloud updater (the default -- it runs at night) or this
    command, for an installation whose owner keeps the updater off (deploy with -SkipUpdater) and updates on their own
    schedule. Both check the same things before anything changes.

      1. READ the signed release: Community -- Invardia's Community channel (anonymous); Pro -- the licence feed
         (-InstallKey + -LicencePath). VERIFY it: signature by an update key built into this version, product, kind,
         ring, a sequence not lower than the last one applied here (no replay), a release that asks for a manual step or
         a newer starting version is held, and a major jump is refused (-AllowMajor takes a planned one).
      2. With -Apply: DOWNLOAD the release archive and check its size and SHA-256 against the signed manifest, unpack it
         into a new folder next to this one (PIM4EntraPS-<version>), and check its VERSION. A folder of an earlier try is used
         only when every file in it is as in that archive. Nothing is installed from any other folder, and nothing without an
         answer from Invardia: the installation goes on as it is.
      3. RUN that release's own Invoke-PimDeployAll.ps1 with the saved profile (see _PimDeployProfile.ps1). Every step that
         is already current is skipped; the schema is upgraded additively before the new version rolls, and a failed health
         check rolls the Manager back. Without -Apply the deploy prints its plan only.

    The profile is written by a successful `Invoke-PimDeployAll.ps1 ... -Apply` (it prints where). No profile
    yet? Run toolssetupInvoke-PimDeployAll.ps1 ... -Apply once (the first install), then use this.

.PARAMETER TenantId
    Which saved profile to use when there is more than one on this machine.
.PARAMETER ProfilePath
    A profile file to use directly.
.PARAMETER SkipPull
    Only show the plan of the code you already have (no release is read or downloaded). It installs nothing: with -Apply it is
    refused, because this folder was not checked against what Invardia signed.
.PARAMETER Apply
    Download the verified release and deploy it. Without it nothing changes: the target version is reported and the deploy
    plan printed. -WhatIf wins over -Apply: nothing is downloaded and the deploy runs as a -WhatIf plan.
.PARAMETER Edition
    Community (default: Invardia's anonymous Community channel) or Pro (the licence feed: needs -InstallKey and -LicencePath).
.PARAMETER Ring
    The release ring to follow (default 3, the public release; the Community channel serves rings 2 and 3).
.PARAMETER InstallKey
    Pro only: this installation's Invardia install key (Settings > Licence).
.PARAMETER LicencePath
    Pro only: the Invardia-issued licence file.
.PARAMETER BaseUrl
    Invardia's address, when not https://invardia.com.
.PARAMETER AllowMajor
    Take a MAJOR version jump on purpose (refused otherwise, framework PUB-8).
.PARAMETER Version
    The version to update to, by number (e.g. 3.0.5): only the version Invardia has released now. An older version cannot be
    installed. Default: the released version.
.PARAMETER DeployArgs
    Extra parameters for the release's deploy (a hashtable), e.g. @{ WebAppAlwaysOn = $true }. A value given here goes before the saved
    one, and after a successful update it is the saved one. It cannot change which installation is updated (TenantId, SubscriptionId,
    ResourceGroup) or how this command runs (Apply, WhatIf, Confirm, ValidateOnly, AcceptBaselineChange, StepRunner): such a value is
    refused and nothing is changed.
.PARAMETER AcceptBaselineChange
    Accept a new version that changes the policy baseline. The update refuses such a version and names this switch;
    give it for that one run when the change is intended. It is never saved into the profile.
.PARAMETER StepRunner
    Test seam only (tests\script-docs): handed to Invoke-PimDeployAll.ps1 -StepRunner.

.EXAMPLE
    .\tools\setup\Update-PimCommunity.ps1            # what would change
    .\tools\setup\Update-PimCommunity.ps1 -Apply     # update to the latest release

.NOTES
    PERMISSIONS AND CHANGES (from Update-PimCommunity.ps1 manifest, PIM Manager, kept in step with the manifest by Test-PimScriptDocs C9p; full page: https://invardia.com/docs/pim/scripts/Update-PimCommunity/)
    The person running it needs:
      - The same rights as the original deploy (Invoke-PimDeployAll.ps1): Owner of the PIM resource group or subscription, signed in through the browser (no Azure CLI) [other, the PIM resource group and subscription] -- The update runs the release's deploy with the saved parameters; every step that is already current is skipped, so in practice it rolls the new version and upgrades the schema. The deploy's own page lists each right.
    What it creates, changes or grants:
      - create a new folder PIM4EntraPS-<version> next to the current one, holding the verified release -- only with -Apply and when a newer release is approved for the ring (This computer) @ this computer -- The release is unpacked from the archive whose size and SHA-256 match the signed manifest, never from an unchecked download. Undo: Delete the folder; the previous release folder is untouched.
      - update the PIM Manager / engine containers, the database schema (additive) and any step the deploy finds out of date -- only with -Apply (PIM resource group (via Invoke-PimDeployAll.ps1)) @ this installation -- Rolls the new version. The schema is upgraded additively before the new version starts, and a failed health check rolls the Manager back. Undo: A failed health check puts the version before back by itself. To go back later, write to Invardia support (support@invardia.com): an older version is never installed from a folder.
    -WhatIf: Reads the saved profile and reports the version; with -SkipPull reads nothing else ('no pull -- -SkipPull'); runs the deploy as a -WhatIf plan ('DEPLOY-ALL PLAN (WHATIF ...', 'WHATIF / PLAN-ONLY -- no changes made'). -WhatIf wins over -Apply: nothing is downloaded. Nothing is changed.
    Undo: A failed health check puts the version before back by itself. To go back later, write to Invardia support (support@invardia.com): an older version is never installed from a folder.

.LINK
    https://invardia.com/docs/pim/scripts/Update-PimCommunity/
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string]$TenantId,
    [string]$ProfilePath,
    [switch]$SkipPull,
    [switch]$Apply,
    [switch]$AcceptBaselineChange,
    [ValidateSet('Community', 'Pro')][string]$Edition = 'Community',
    [ValidateRange(0, 3)][int]$Ring = 3,
    [string]$InstallKey,
    [string]$LicencePath,
    [string]$BaseUrl = '',
    [switch]$AllowMajor,
    [string]$Version,
    [hashtable]$DeployArgs,
    # --- test seam (tests\script-docs\Update-PimCommunity.case.ps1) ---
    [scriptblock]$StepRunner
)

#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '_PimDeployProfile.ps1')
. (Join-Path $PSScriptRoot '_PimScriptDoc.ps1')
$solRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$null = Start-PimScriptRun -Script 'Update-PimCommunity'
$script:updRc = 0
try {
# -WhatIf wins over -Apply: nothing is fetched, nothing is pulled, the deploy prints its plan only.
$whatIfOnly = [bool]$WhatIfPreference
if ($Apply -and -not $PSCmdlet.ShouldProcess($solRoot, 'download the verified signed release and deploy it')) { $Apply = $false }

# --- which profile -----------------------------------------------------------------------------------
if (-not "$ProfilePath".Trim()) {
    $dir = Get-PimDeployProfileDir
    $all = @(if (Test-Path $dir) { Get-ChildItem -Path $dir -Filter '*.json' -File | Where-Object { $_.Name -notlike '*.update-sequence.json' } })   # the note of what was installed (below) is no profile
    if ("$TenantId".Trim()) { $all = @($all | Where-Object { $_.Name -like "$($TenantId.Trim())-*" }) }
    if (-not $all.Count) { throw "no deploy profile found in $dir$(if ($TenantId) { " for tenant $TenantId" }). Run the first install (toolssetupInvoke-PimDeployAll.ps1 ... -Apply) once; it saves the profile this updater re-uses." }
    if ($all.Count -gt 1) { throw "more than one deploy profile in ${dir}: $(@($all.Name) -join ', ') -- pick one with -TenantId or -ProfilePath" }
    $ProfilePath = $all[0].FullName
}
$prof = Read-PimDeployProfile -Path $ProfilePath
Write-Host "deploy profile : $ProfilePath (saved $($prof.savedUtc), deployed version $($prof.version))" -ForegroundColor Cyan
if (@($prof.omitted).Count) { Write-Host "not in the profile (they carry a secret): $(@($prof.omitted) -join ', ') -- this updater cannot supply them" -ForegroundColor Yellow }

# --- the code: the SIGNED release, never a bare git pull ----------------------------------------------------
# COMMUNITY-INCLOUD-UPDATER (owner 2026-10-28): this manual command is a real choice ("i like the manual update as backup ...
# just in case that customers dont trust the update mechanism for security reason"), so it checks EXACTLY what the in-cloud
# updater checks -- Invardia's signed manifest (signature by an embedded key, product, kind, ring, sequence, minFromVersion,
# manualStep, major jump), then the archive's size + SHA-256 -- and deploys from the VERIFIED archive. Community: the
# anonymous Community channel; Pro: the licence feed (-InstallKey + -LicencePath). It used to trust 'git pull'.
function Get-PimLocalVersion { param([string]$Root = $solRoot) $f = Join-Path $Root 'VERSION'; if (Test-Path $f) { "$(Get-Content $f -Raw)".Trim() } else { '' } }
$before = Get-PimLocalVersion
$deployScript = Join-Path $PSScriptRoot 'Invoke-PimDeployAll.ps1'
$seqFile = "$ProfilePath.update-sequence.json"   # the manual path's own replay watermark, next to the profile
$pendingSeq = $null
$checked = ''   # FOLDER-CHECKED-1: the release folder this run compared with the file Invardia signed. Only that one is installed
$wanted = "$Version".Trim().TrimStart('v')
if ($SkipPull -and $wanted) { throw '-Version cannot be used together with -SkipPull: -SkipPull shows the plan of the code you already have. Nothing was changed' }
if ($SkipPull) {
    Write-Host "code           : $before (no pull -- -SkipPull)" -ForegroundColor DarkGray
} else {
    . (Join-Path $PSScriptRoot '_PimInstallProPackage.ps1')   # Get-PimInstallTreeSha
    . (Join-Path $solRoot 'engine\_shared\PIM-InvardiaUpdate.ps1')
    $kind = $(if ($Edition -eq 'Pro') { 'code' } else { 'community' })
    $applied = 0
    try { if (Test-Path -LiteralPath $seqFile) { $sj = Get-Content -Raw -LiteralPath $seqFile | ConvertFrom-Json; $k = "$kind-r$Ring"; if ($sj.PSObject.Properties[$k]) { $applied = [int]$sj.$k } } } catch { throw "the note of the last installed release could not be read ($seqFile), so an older release would not be noticed. Nothing changed. Put the file back from a backup; if there is none, look which version runs here, delete the file and run this again" }
    if ($Edition -eq 'Pro') {
        if (-not "$InstallKey".Trim() -or -not "$LicencePath".Trim()) { throw 'Pro: -InstallKey and -LicencePath are needed to read the signed Pro release feed (Settings > Licence shows the install key)' }
        . (Join-Path $solRoot 'engine\_shared\PIM-LicenceRequest.ps1')
        $lic = ConvertTo-PimInvardiaLicenceText -Value (Get-Content -Raw -LiteralPath $LicencePath)
        $p = Invoke-PimInvardiaManifestPull -Http { param($m, $u, $b, $h) Invoke-PimLicenceHttp -Method $m -Url $u -Body $b -Headers $h } -BaseUrl $BaseUrl -InstallKey $InstallKey -LicenceText $lic -Ring $Ring
    } else {
        $p = Invoke-PimInvardiaCommunityPull -BaseUrl $BaseUrl -Ring $Ring
    }
    if ($p.status -eq 204 -and $wanted) {
        throw "there is no version to install right now ($($p.reason)). Nothing was changed"
    } elseif ($p.status -eq 204) {
        Write-Host "code           : $before -- $($p.reason)" -ForegroundColor Green
    } elseif ($p.status -ne 200) {
        throw "the signed release could not be read: $($p.reason)"
    } else {
        $v = Test-PimInvardiaManifest -Response $p.body -Kind $kind -AppliedSequence $applied -RunningVersion $before -Ring $Ring
        if (-not $v.ok) { throw "the release was REFUSED -- nothing changed: $($v.reason)" }
        if ($v.hold) { throw "the release is HELD -- nothing changed: $($v.reason)" }
        Write-Host "signed release : $($v.reason) -- verified (signature, product, kind, ring, sequence)" -ForegroundColor Green
        if ($wanted -and $wanted -ne "$($v.version)") {
            $older = (Compare-PimReleaseVersion $wanted $v.version) -lt 0
            throw "$wanted is $(if ($older) { 'an older version and cannot be installed' } else { 'not released by Invardia' }); the version that can be installed is $($v.version) (run the command without -Version). Nothing was changed"
        }
        if ($wanted -and $before -and (Compare-PimReleaseVersion $wanted $before) -lt 0) { throw "$wanted is an older version than the $before you have and cannot be installed. Nothing was changed" }
        $cmp = $(if ($before) { Compare-PimReleaseVersion $v.version $before } else { 1 })
        if ($cmp -le 0) { Write-Host "code           : $before -- already the latest the ring approves ($($v.version))" -ForegroundColor Green }
        if ($cmp -ge 0) {
            if ($cmp -gt 0) {
                $mj = Test-PimUpdateMajorJump -RunningVersion $before -Target $v.version -AllowMajor:$AllowMajor
                if (-not $mj.ok) { throw $mj.reason }
                Write-Host "code           : $before -> $($v.version)" -ForegroundColor Green
            }
            if ($Apply -and -not $whatIfOnly) {
                $dest = Join-Path (Split-Path -Parent $solRoot) ("PIM4EntraPS-{0}" -f $v.version)
                $zip = Join-Path ([IO.Path]::GetTempPath()) ("pim-release-{0}.zip" -f $v.version)
                $d = Save-PimInvardiaArchive -Url $v.downloadUrl -OutFile $zip -ExpectedSha256 $v.sha256 -ExpectedSize $v.size
                if (-not $d.ok) { Remove-Item -LiteralPath $zip -Force -ErrorAction SilentlyContinue; throw "the archive was REFUSED -- nothing changed: $($d.reason)" }
                Write-Host "archive        : $($d.bytes) bytes, size + SHA-256 match the signed manifest" -ForegroundColor Green
                $stage = Join-Path ([IO.Path]::GetTempPath()) ("pim-release-{0}-{1}" -f $v.version, ([guid]::NewGuid().ToString('N').Substring(0, 6)))
                try {
                    Expand-Archive -LiteralPath $zip -DestinationPath $stage -Force
                    # Community zip = the release tree at its root; Pro zip = pim-manager-src-<v>/SOLUTIONS/PIM4EntraPS
                    $tree = $stage
                    $proTree = Join-Path $stage ("pim-manager-src-{0}\SOLUTIONS\PIM4EntraPS" -f $v.version)
                    if (Test-Path -LiteralPath (Join-Path $proTree 'VERSION')) { $tree = $proTree }
                    elseif (-not (Test-Path -LiteralPath (Join-Path $tree 'VERSION'))) {
                        $tops = @(Get-ChildItem -LiteralPath $stage -Directory); if ($tops.Count -eq 1) { $tree = $tops[0].FullName }
                    }
                    $inVer = Get-PimLocalVersion -Root $tree
                    if ($inVer -ne $v.version) { throw "the archive holds version '$inVer', the signed manifest says $($v.version) -- refused" }
                    # a folder of an earlier try is used only when every file in it is as in the file Invardia signed
                    if (Test-Path -LiteralPath $dest) {
                        $want = Get-PimInstallTreeSha -Root $tree
                        if (-not $want -or (Get-PimInstallTreeSha -Root $dest) -ne $want) {
                            Write-Host "$dest is not as Invardia signed it, so it is not used" -ForegroundColor Yellow
                            $dest = "$dest-$([guid]::NewGuid().ToString('N').Substring(0, 6))"
                        }
                    }
                    if (-not (Test-Path -LiteralPath $dest)) { Move-Item -LiteralPath $tree -Destination $dest }
                    Save-PimCheckedRelease -Folder $dest -Zip $zip -Answer $p.body   # what the deploy checks again before it installs
                    $checked = $dest
                } finally {
                    Remove-Item -LiteralPath $zip -Force -ErrorAction SilentlyContinue
                    Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
                }
                Write-Host "verified tree  : $dest (run future updates from there)" -ForegroundColor Green
                # G6: the NEW release's own deploy runs -- it knows the parameters that release added.
                $deployScript = Join-Path $dest 'tools\setup\Invoke-PimDeployAll.ps1'
                $pendingSeq = @{ key = "$kind-r$Ring"; value = [int]$v.sequence }
            } elseif ($cmp -gt 0) {
                Write-Host "                 (plan only: nothing downloaded; the plan below is for the code you have now -- re-run with -Apply)" -ForegroundColor DarkYellow
            }
        }
    }
}

# --- the deploy ----------------------------------------------------------------------------------------
# The person's own values are taken first: $DeployArgs and $deployArgs are one variable, upper and lower case do not count.
$ownArgs = @{}; if ($PSBoundParameters.ContainsKey('DeployArgs') -and $PSBoundParameters['DeployArgs']) { $ownArgs = $PSBoundParameters['DeployArgs'] }
$refused = @(@($ownArgs.Keys) | Where-Object { "$_" -in 'TenantId', 'SubscriptionId', 'ResourceGroup', 'Apply', 'WhatIf', 'Confirm', 'ValidateOnly', 'AcceptBaselineChange', 'StepRunner' })
if ($refused.Count) { throw "-DeployArgs cannot change $($refused -join ', '): which installation is updated comes from the saved profile, and how it runs from this command's own switches. Nothing was changed" }
$deployArgs = $prof.parameters
if ($Apply) { $deployArgs['Apply'] = $true }
if ($whatIfOnly) { $deployArgs['WhatIf'] = $true }
if ($StepRunner) { $deployArgs['StepRunner'] = $StepRunner }
# COMMUNITY-TEST-ENV G1: the update's refusal of a policy-baseline change names -AcceptBaselineChange -- passed on, one run only
# (never saved into the profile).
if ($AcceptBaselineChange) { $deployArgs['AcceptBaselineChange'] = $true }
# G6: a person's own value goes before the saved one, also for a parameter a newer release's deploy added.
foreach ($k in @($ownArgs.Keys)) { $deployArgs[$k] = $ownArgs[$k] }
# FOLDER-CHECKED-1 (decided by Invardia 2026-12-29): nothing is installed from a folder this run did not check. The plan may be shown.
if ($deployArgs['Apply'] -and -not $deployArgs['WhatIf'] -and -not $checked) {
    if ($SkipPull) {
        Write-Host "Nothing was installed. -SkipPull reads no release, so the folder $solRoot was not checked against what Invardia signed. Run this command without -SkipPull, or use these two lines. They download the released version, check it and install it:" -ForegroundColor Red
        foreach ($l in @(Get-PimInstallCommandLines -Edition $Edition)) { Write-Host "  $l" }
        throw 'Nothing was installed'
    }
    Write-Host 'Nothing was installed: Invardia has no version to install here now. The installation goes on as it is.' -ForegroundColor Yellow
} else {
    $global:LASTEXITCODE = 0
    & $deployScript @deployArgs
    $script:updRc = $LASTEXITCODE
}
# The sequence this run applied becomes the manual path's replay watermark -- only after a deploy that succeeded.
if ($pendingSeq -and $script:updRc -eq 0) {
    try {
        $sj = [ordered]@{}; if (Test-Path -LiteralPath $seqFile) { $o = Get-Content -Raw -LiteralPath $seqFile | ConvertFrom-Json; foreach ($pp in $o.PSObject.Properties) { $sj[$pp.Name] = $pp.Value } }
        $sj[$pendingSeq.key] = $pendingSeq.value
        [IO.File]::WriteAllText($seqFile, ($sj | ConvertTo-Json -Compress))
    } catch { Write-Warning "the applied sequence was not recorded ($($_.Exception.Message)) -- the same release is simply seen again next time" }
}
} finally { Stop-PimScriptRun -Script 'Update-PimCommunity' }
# The deploy's own verdict is the update's verdict (an unverified or failed deploy is not a success):
# exit $LASTEXITCODE of the deploy, carried past the finally that closes the transcript.
exit $script:updRc
