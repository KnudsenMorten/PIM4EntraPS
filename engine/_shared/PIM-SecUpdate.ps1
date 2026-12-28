<#
.SYNOPSIS
    SEC-PATCH-PIPELINE-1 pt 8 (owner 2026-11-27 via Invardia: "and dont run except when needed"; "make sure to tell them to
    make sec img solution cost efficient"): what is LEFT of the separate security image job caj-pim-secupdate.

.DESCRIPTION
    ⛔ SUPERSEDED 2026-11-27 (owner via Invardia, "and dont run except when needed"): "the separate image-only job
       caj-pim-secupdate, every 15 minutes (7,22,37,52), created by the updater at every install (3.1.72 K5: absent = ON),
       its own entry tools/pim-engine/secupdate-job-entry.ps1, the plan view tools/setup/Deploy-PimSecUpdateJob.ps1 and the
       opt-out pim.Settings 'SecUpdateJob'". The job, its entry, the plan view and their tests are DELETED.
    🔒 NOW: NO separate job. A security (image-only, <build>.N) release reaches an install through the UPDATER it already has:
       its UPDATE NOW quarter cron (every 15 minutes on every ring by default, PIM-UpdateNow.ps1 Get-PimUpdateNowQuarterCron /
       Get-PimUpdateNowDefaultRings) asks Invardia POST /head (the cheap check, one call); an image-only release of the
       running build in that answer (Test-PimUpdateNowImageOnly, IMAGE-30MIN-1) runs the update IN THAT SLOT, and the
       update takes its image-only path (Get-PimImageOnlyUpdateDecision, PIM-UpdateLifecycle.ps1): no schema step, no
       quiesce / run gate, the Single + ONE active revision last step, the post-update heartbeat. No new job, no new schedule.
    🔒 caj-pim-secupdate is NEVER created. Invoke-PimSecUpdateConverge (the updater's step 2e-secupdate) only SAYS when one from
       3.1.70-3.1.72 is still there; it is not removed (ORDER-ONLY-ADD, owner 2026-12-27).
    Kept here because others reuse them: the Dockerfile pin helpers (the image-patch job, internal/ops/jobs).
    PS 5.1-parse-safe, no modules, no az. Tests: tests/Test-PimSecUpdate.ps1.

      Get-PimSecUpdateJobName / Get-PimSecUpdateAcaApiVersion   literals (the job the converge looks for)
      Invoke-PimSecUpdateConverge       says when a caj-pim-secupdate is left; never removes or creates one
      Get-PimDockerfileBasePins         the pinned digests of one FROM image in a Dockerfile text (the image-patch job's)
      Set-PimDockerfileBasePins         move those pins to one digest (text in, text out; the image-patch job's)
#>
#Requires -Version 5.1
Set-StrictMode -Off

function Get-PimSecUpdateJobName      { return 'caj-pim-secupdate' }
function Get-PimSecUpdateAcaApiVersion { return '2025-01-01' }
function Get-PimSecUpdateBaseImage {
    <# PURE. LITERAL. The ONE base PIM pins (tools/pim-manager/Dockerfile, four FROM lines since NET10-PS76). #>
    return [ordered]@{ registry = 'mcr.microsoft.com'; repository = 'dotnet/sdk'; tag = '10.0-noble'; from = 'mcr.microsoft.com/dotnet/sdk:10.0-noble' }
}

function Get-PimSecUpdateField {
    <# PURE. A member of a parsed JSON object or a dictionary, $null when absent. #>
    param($Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    if ($Object -is [System.Collections.IDictionary]) { if ($Object.Contains($Name)) { return $Object[$Name] }; return $null }
    $p = $Object.PSObject.Properties[$Name]
    if ($p) { return $p.Value }
    return $null
}

function Invoke-PimSecUpdateConverge {
    <#
      caj-pim-secupdate (3.1.70-3.1.72) is NEVER created. When the install still has one, it is only SAID: ORDER-ONLY-ADD (owner
      2026-12-27, "no more removing of permissions as a start, only add") -- deleting the job takes its identity and that identity's rights
      with it. One GET, never a write. SUPERSEDED: "it is DELETED and the delete read back" (2026-11-27, SEC-PATCH-PIPELINE-1 pt 8).
      -Arm { param($method, $path, $body) } (path WITH api-version; a GET of an absent resource returns $null or throws).
      Only $null or a 404 / NotFound is "no job"; ANY other error = state 'failed' + a warn line. NEVER throws.
      @{ lines; changed; warnings; state = absent|kept|failed; writes (always 0) }.
    #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][scriptblock]$Arm)
    $lines = New-Object System.Collections.Generic.List[object]
    $add = { param($level, $text) $lines.Add([pscustomobject]@{ id = 'secupdate'; level = $level; text = $text }) }
    $state = 'failed'; $jn = Get-PimSecUpdateJobName; $job = $null; $err = ''
    try { $job = & $Arm 'GET' "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/jobs/$jn`?api-version=$(Get-PimSecUpdateAcaApiVersion)" $null }
    catch {
        $m = "$($_.Exception.Message)"; $code = 0; try { $code = [int]$_.Exception.Response.StatusCode } catch { $code = 0 }
        if ($code -ne 404 -and $m -notmatch '(?i)\b404\b|ResourceNotFound|NotFound') { $err = ($m -split "`n")[0] }
    }
    if ($err) { & $add 'warn' "secupdate: $jn could not be read ($err) -- nothing changed; the next run reads again" }
    elseif (-not $job) { $state = 'absent'; & $add 'info' "secupdate: no $jn on this install (security images come through the updater's 15-minute check)" }
    else { $state = 'kept'; & $add 'note' "secupdate: $jn is left from an earlier version and is not used any more; it stays (PIM removes nothing by itself)" }
    $arr = @($lines.ToArray())
    return [pscustomobject]@{ lines = $arr; changed = 0; warnings = @($arr | Where-Object { $_.level -eq 'warn' }).Count; state = $state; writes = 0 }
}

function Get-PimDockerfileBasePins {
    <# PURE. The distinct sha256 pins of 'FROM <From>@sha256:...' lines (default: Microsoft's sdk:10.0-noble). #>
    param([AllowEmptyString()][string]$Text, [string]$From = (Get-PimSecUpdateBaseImage).from)
    $ms = [regex]::Matches("$Text", "(?m)^FROM\s+$([regex]::Escape($From))@(sha256:[0-9a-f]{64})")
    return @($ms | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique)
}

function Set-PimDockerfileBasePins {
    <#
      PURE. Every 'FROM <From>@sha256:<x>' line moved to -Digest; nothing else in the text changes (line ends kept).
      @{ ok; text; old = @(<pins before>); changed; reason }. No pinned FROM line = not ok (the pin format changed: refuse,
      never build an unpinned image).
    #>
    param([AllowEmptyString()][string]$Text, [Parameter(Mandatory)][string]$Digest, [string]$From = (Get-PimSecUpdateBaseImage).from)
    $d = "$Digest".Trim().ToLowerInvariant()
    if ($d -notmatch '^sha256:[0-9a-f]{64}$') { return @{ ok = $false; text = $Text; old = @(); changed = $false; reason = "'$Digest' is not a sha256 digest" } }
    $old = @(Get-PimDockerfileBasePins -Text $Text -From $From)
    if (-not $old.Count) { return @{ ok = $false; text = $Text; old = @(); changed = $false; reason = "no pinned 'FROM $From@sha256:' line -- refusing to build an unpinned base" } }
    $rx = "(?m)^(FROM\s+$([regex]::Escape($From))@)sha256:[0-9a-f]{64}"
    $new = [regex]::Replace("$Text", $rx, ('${1}' + $d))
    return @{ ok = $true; text = $new; old = $old; changed = ($new -cne "$Text"); reason = '' }
}

# ⛔ SUPERSEDED 2026-11-27 (SEC-PATCH-PIPELINE-1 pt 8, owner via Invardia "and dont run except when needed") and DELETED with
# their tests: Get-PimSecUpdateSettingName / -StateName / -UpdaterMinute / -Cron / -EntryPath / -RetryMinutes / -Resources /
# -TimeoutSeconds / -DockerfilePath, Test-PimSecUpdateEnabled, New-PimSecUpdateSettingValue, Get-PimSecUpdateRightsNeeds,
# Test-PimSecUpdateRightsListed, Get-PimSecUpdateSignIn, Get-PimSecUpdateJobSpec, Get-PimSecUpdateJobDrift,
# Get-PimSecUpdateDecision, Test-PimSecUpdateHeld, Test-PimSecUpdateExecutionsRunning, Get-PimSecUpdatePreSwapVerdict,
# Wait-PimSecUpdateOtherIdle, New-PimSecUpdateStateRecord, Get-PimSecUpdateCostBasis (the job they served no longer exists;
# the updater's image-only path has its own: Get-PimImageOnlyUpdateDecision, Invoke-PimRevisionModeCheck).
