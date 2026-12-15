<#
  PIM4EntraPS -- roll a Container App over ARM REST, with no `az` CLI.

  🔴 WHY THIS EXISTS (§53). PIM v2 is 100% cloud and has no unattended updater: every
  environment updates only when a human runs the deploy, which does not scale past a handful of
  customers. The updater has to run INSIDE the customer's cloud, on a schedule -- and the only
  scheduled compute a PIM environment has is Container Apps Jobs (the pattern `ca-pim-tick` and
  the MSP downlink job already use, per the operator's 2026-06-17 directive: "an Azure Container
  Apps scheduled JOB (cron), NOT a Windows scheduled task ... all run in cloud only compute").

  🪤 AND THAT IS WHY IT CANNOT REUSE Update-PimContainers.ps1. That roller drives everything
  through the `az` CLI, and the Manager image is mcr.microsoft.com/dotnet/sdk:10.0-noble (pwsh 7.6)
  with a pinned SQL driver and nothing else -- no az, no modules. Putting the Azure CLI into every
  customer's container to roll a container is a large dependency added to the one place this
  codebase has kept deliberately thin. ARM is a REST API and this solution already speaks it:
  `Invoke-PimArm` (PIM-Rest.ps1) carries the token, the retries and the api-version.

  🔑 READ-MODIFY-WRITE, NEVER A BLIND PATCH. A PATCH that sends only
  `properties.template.containers[0].image` replaces the container ARRAY, and every env var,
  resource limit and probe on that container goes with it. So the app is GET first, the image
  swapped inside the object that came back, and the whole template written again.

  A JOB MAY ROLL AN APP. They are separate ARM resources: rolling ca-pim-manager does not touch
  the container the job itself runs in, so the job completes normally. The one thing a container
  cannot do is roll the app it is *itself* running in -- which is why the updater is a Job and not
  a feature of the Manager.

  PS 5.1-safe. No modules, no az. Dot-source PIM-Rest.ps1 before this file.
#>

Set-StrictMode -Off

# Container Apps control plane. Pinned deliberately: a floating api-version turns a silent
# platform change into a broken updater in ~100 tenants at 03:00.
$script:PimAcaApi = '2025-01-01'

function Get-PimAcaAppId {
    param(
        [Parameter(Mandatory)][string]$SubscriptionId,
        [Parameter(Mandatory)][string]$ResourceGroup,
        [Parameter(Mandatory)][string]$Name
    )
    "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/containerApps/$Name"
}

function Get-PimAcaApp {
    <# The whole app object. Everything else works from what this returns. #>
    param(
        [Parameter(Mandatory)][string]$SubscriptionId,
        [Parameter(Mandatory)][string]$ResourceGroup,
        [Parameter(Mandatory)][string]$Name
    )
    Invoke-PimArm -Method GET -Path (Get-PimAcaAppId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $Name) -ApiVersion $script:PimAcaApi
}

function Resolve-PimUpdaterManagerUrl {
    <#
      PURE. MANAGER-URL-FROM-UPDATER (owner 2026-11-03 via Invardia; framework 8.9 "endpoints reported by the install"): the
      Manager's address from what ARM says the app IS -- its custom hostname first, else the ingress FQDN -- and whether the
      updater writes it to pim.Settings 'ManagerUrl'. The SAME rule as the Manager's own first-sign-in write (Open-PimManager
      §79.3 / §80.1): written when empty; an address that was only the platform FQDN is upgraded once to the custom hostname; a
      value someone set to anything else is NEVER overwritten. An internal-only ingress is the internal address (said as
      such, never guessed); no ingress = nothing written.
      -> @{ url; write; internal; reason }
    #>
    param([AllowNull()][object]$App, [AllowEmptyString()][AllowNull()][string]$Current = '')
    $ing = $null
    try { $ing = $App.properties.configuration.ingress } catch { $ing = $null }
    $fqdn = if ($ing) { "$($ing.fqdn)".Trim().ToLowerInvariant() } else { '' }
    if (-not $fqdn) { return @{ url = ''; write = $false; internal = $false; reason = 'the Manager app has no ingress address -- nothing recorded' } }
    $internal = ($ing.PSObject.Properties['external'] -and $ing.external -eq $false)
    $custom = @(@($ing.customDomains) | Where-Object { $_ -and "$($_.name)".Trim() } | ForEach-Object { "$($_.name)".Trim().ToLowerInvariant() }) | Select-Object -First 1
    $platform = "https://$fqdn"
    $url = if ($custom) { "https://$custom" } else { $platform }
    $cur = "$Current".Trim().Trim('"').TrimEnd('/').ToLowerInvariant()
    $kind = if ($internal) { 'the internal address (the ingress is internal only)' } elseif ($custom) { 'the custom hostname' } else { 'the ingress address' }
    if (-not $cur) { return @{ url = $url; write = $true; internal = $internal; reason = "recorded: $kind" } }
    if ($cur -eq $url) { return @{ url = $url; write = $false; internal = $internal; reason = 'unchanged' } }
    if ($custom -and $cur -eq $platform) { return @{ url = $url; write = $true; internal = $internal; reason = 'upgraded from the platform address to the custom hostname' } }
    return @{ url = $url; write = $false; internal = $internal; reason = 'an address set by someone else is kept' }
}

function Get-PimAcaAuthConfig {
    <# The app's authConfigs/current (Easy Auth). Read-only. Throws like Get-PimAcaApp (a 404 = the app has none). #>
    param(
        [Parameter(Mandatory)][string]$SubscriptionId,
        [Parameter(Mandatory)][string]$ResourceGroup,
        [Parameter(Mandatory)][string]$Name
    )
    Invoke-PimArm -Method GET -Path ((Get-PimAcaAppId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $Name) + '/authConfigs/current') -ApiVersion $script:PimAcaApi
}

function Get-PimAcaAppImage {
    <#
      The image the app's template currently declares, for the container that matters.
      🪤 -ContainerName, not [0]. An app with a sidecar has more than one container and the order
      is not guaranteed, so "the first one" is a coin flip that reads as working until the day it
      is not. Falls back to the single container when there is exactly one.
    #>
    param([Parameter(Mandatory)][object]$App, [string]$ContainerName)
    $containers = @($App.properties.template.containers)
    if (-not $containers.Count) { return '' }
    if ("$ContainerName".Trim()) {
        $c = @($containers | Where-Object { "$($_.name)" -eq "$ContainerName".Trim() }) | Select-Object -First 1
        if ($c) { return "$($c.image)" }
        return ''
    }
    if ($containers.Count -eq 1) { return "$($containers[0].image)" }
    return ''
}

function Get-PimAcaManagerContainer {
    <#
      The MANAGER's container on the ca-pim-manager app, never "the first one".
      🪤 On a sign-in front install (CR7, framework 12.11g) the app carries two containers and [0] is
      'signin-front': a version read of [0] says 1.2.1, and a rollback written into [0] puts the Manager
      image into the front (2026-10-21). By name; else the only container; else the one that is not the
      front; else $null (the caller refuses to guess).
    #>
    param([Parameter(Mandatory)][AllowNull()][object]$App, [string]$ContainerName = 'ca-pim-manager')
    if (-not $App) { return $null }
    $containers = @(@($App.properties.template.containers) | Where-Object { $_ })
    if (-not $containers.Count) { return $null }
    if ("$ContainerName".Trim()) {
        $c = @($containers | Where-Object { "$($_.name)" -eq "$ContainerName".Trim() }) | Select-Object -First 1
        if ($c) { return $c }
    }
    if ($containers.Count -eq 1) { return $containers[0] }
    $notFront = @($containers | Where-Object { "$($_.name)" -ne 'signin-front' })
    if ($notFront.Count -eq 1) { return $notFront[0] }
    return $null
}

function Set-PimAcaAppImage {
    <#
      Swap the image on ONE named container and write the template back whole.
      Returns the ARM response. Does not wait -- see Wait-PimAcaProvisioned.
    #>
    param(
        [Parameter(Mandatory)][string]$SubscriptionId,
        [Parameter(Mandatory)][string]$ResourceGroup,
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$Image,
        [string]$ContainerName,
        [hashtable]$ExtraEnv,                     # env vars to set/replace on that container
        # PIM 100.114 (framework 12.16): the size this SAME write must carry. { param($Container, $App) } is asked with the
        # container and the app AS JUST READ and answers @{ change; Cpu; Memory; Tags } (the updater passes
        # Get-PimManagerAppResize, PIM-TenantSizing.ps1). change = $false, $null, or no -Resize at all -> the resources
        # go back EXACTLY as they were read: a roll never lowers (or changes) an app's size by itself.
        # ONE WRITE. A resize as its own PATCH right after the image PATCH is refused "HTTP 409 ...OperationInProgress"
        # (the 100.50 lesson, Invoke-PimArmBusyRetry below) and would restart the app twice.
        [scriptblock]$Resize,
        # filled with what the write carried for the size: ['applied'] = @{ app; from; cpu; memory; detail } (absent = none)
        [hashtable]$ResizeOut,
        # CR7 (framework 12.11g, PIM 100.168): OTHER named containers of the same revision whose image moves in THIS write
        # (@{ 'signin-front' = '<registry>/signin-front:1.1.0' }) -- the sign-in front rolls together with the Manager, one
        # write, one new revision. A name the template does not carry is skipped (never added). Empty = today's write.
        [hashtable]$SidecarImages
    )
    $app = Get-PimAcaApp -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $Name
    if (-not $app) { throw "Set-PimAcaAppImage: container app '$Name' not found in $ResourceGroup." }
    $containers = @($app.properties.template.containers)
    if (-not $containers.Count) { throw "Set-PimAcaAppImage: '$Name' declares no containers." }

    $target = if ("$ContainerName".Trim()) {
                  @($containers | Where-Object { "$($_.name)" -eq "$ContainerName".Trim() }) | Select-Object -First 1
              } elseif ($containers.Count -eq 1) { $containers[0] } else { $null }
    if (-not $target) {
        throw ("Set-PimAcaAppImage: cannot tell which of $($containers.Count) containers on '$Name' to roll. " +
               "Pass -ContainerName. Refusing to guess -- rolling the wrong container is silent.")
    }
    $target.image = $Image
    if ($SidecarImages -and $SidecarImages.Count) {
        foreach ($scName in @($SidecarImages.Keys)) {
            if ("$scName" -eq "$($target.name)" -or -not "$($SidecarImages[$scName])".Trim()) { continue }
            $sc = @($containers | Where-Object { "$($_.name)" -eq "$scName" }) | Select-Object -First 1
            if ($sc) { $sc.image = "$($SidecarImages[$scName])".Trim() }
        }
    }

    if ($ExtraEnv -and $ExtraEnv.Count) {
        # Read-modify-write here too: keep every variable the container already has.
        $env = New-Object System.Collections.Generic.List[object]
        foreach ($e in @($target.env)) { if ($e -and -not $ExtraEnv.ContainsKey("$($e.name)")) { [void]$env.Add($e) } }
        foreach ($k in $ExtraEnv.Keys) { [void]$env.Add([pscustomobject]@{ name = "$k"; value = "$($ExtraEnv[$k])" }) }
        $target | Add-Member -NotePropertyName env -NotePropertyValue @($env.ToArray()) -Force
    }

    # PATCH with the FULL template we just read back, not a fragment.
    $body = @{ properties = @{ template = $app.properties.template } }
    if ($Resize) {
        # A sizing answer that cannot be computed must never stop (or change) the roll: the size simply stays as read.
        $rz = $null
        try { $rz = & $Resize $target $app } catch { $rz = $null }
        $rzCpu = 0.0; $rzMem = ''
        if ($rz -and [bool]$rz.change) {
            $rzMem = "$($rz.Memory)".Trim()
            if (-not [double]::TryParse(("$($rz.Cpu)".Trim()), [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$rzCpu)) { $rzCpu = 0.0 }
        }
        if ($rzCpu -gt 0 -and $rzMem -match '^\d+(\.\d+)?Gi$') {
            $was = ''; if ($target.resources) { $was = "$($target.resources.cpu) CPU / $($target.resources.memory)" }
            if ($null -eq $target.resources) { $target | Add-Member -NotePropertyName resources -NotePropertyValue ([pscustomobject]@{}) -Force }
            $target.resources | Add-Member -NotePropertyName cpu -NotePropertyValue $rzCpu -Force
            $target.resources | Add-Member -NotePropertyName memory -NotePropertyValue $rzMem -Force
            # the app's OWN tags plus the sizing record, in the same write (never a second PATCH)
            if ($rz.Tags -and $rz.Tags.Count) { $body['tags'] = $rz.Tags }
            if ($null -ne $ResizeOut) { $ResizeOut['applied'] = [pscustomobject]@{ app = $Name; from = $was; cpu = $rzCpu; memory = $rzMem; detail = "$($rz.detail)" } }
        }
    }
    Invoke-PimArm -Method PATCH -Path (Get-PimAcaAppId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $Name) `
                  -Body $body -ApiVersion $script:PimAcaApi
}

function Wait-PimAcaProvisioned {
    <#
      Poll until the app leaves 'InProgress'. Returns the final provisioningState.
      🪤 A roll that returns before ARM has finished is how a "successful" update is followed by a
      health check against the OLD revision -- the deploy path learned this the hard way (BUG-44,
      the create that returns as soon as ARM accepts it).
    #>
    param(
        [Parameter(Mandatory)][string]$SubscriptionId,
        [Parameter(Mandatory)][string]$ResourceGroup,
        [Parameter(Mandatory)][string]$Name,
        [int]$TimeoutSeconds = 600,
        [int]$PollSeconds = 10
    )
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    $state = 'Unknown'
    while ((Get-Date) -lt $deadline) {
        $app = Get-PimAcaApp -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $Name
        $state = "$($app.properties.provisioningState)"
        if ($state -and $state -notmatch '(?i)^(InProgress|Waiting|Deleting)$') { return $state }
        Start-Sleep -Seconds $PollSeconds
    }
    return "TimedOut($state)"
}

function Get-PimAcaActiveRevision {
    <#
      The ACTIVE revision, newest first.
      🪤 Not [0]. Measured on the az path: the API returns revisions in an order that put the
      OLDEST first, so "[0]" reported a revision that was not serving -- and the auto-rollback then
      used it as its target. Filter on active, sort by creation, take the last.
    #>
    param(
        [Parameter(Mandatory)][string]$SubscriptionId,
        [Parameter(Mandatory)][string]$ResourceGroup,
        [Parameter(Mandatory)][string]$Name
    )
    $appId = Get-PimAcaAppId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $Name
    $path = $appId + '/revisions'
    # ROLL-HEALTH-PAGING (live 2026-11-05, internal, 3.0.43): listing EVERY revision of an app with a long history pages
    # with a skipToken that Azure expired mid-listing ("HTTP 400 PaginationTokenExpired") -- the health check threw and a
    # healthy roll was ROLLED BACK. First: the app's own latestReadyRevisionName, read with ONE GET; only when that does not
    # answer an active revision, the full list (restarted once from the beginning when its paging token expires).
    try {
        $appNow = Invoke-PimArm -Method GET -Path $appId -ApiVersion $script:PimAcaApi
        $latest = "$($appNow.properties.latestReadyRevisionName)".Trim()
        if ($latest) {
            $one = Invoke-PimArm -Method GET -Path "$path/$latest" -ApiVersion $script:PimAcaApi
            if ($one -and $one.properties -and $one.properties.active) { return $one }
        }
    } catch { }
    $revs = $null
    for ($try = 1; $try -le 2 -and $null -eq $revs; $try++) {
        try { $revs = @(Invoke-PimArm -Method GET -Path $path -ApiVersion $script:PimAcaApi -All) }
        catch { if ($try -ge 2 -or "$($_.Exception.Message)" -notmatch '(?i)PaginationTokenExpired|pagination token') { throw } }
    }
    @($revs | Where-Object { $_.properties.active }) |
        Sort-Object { try { [datetimeoffset]$_.properties.createdTime } catch { [datetimeoffset]::MinValue } } |
        Select-Object -Last 1
}

function Invoke-PimAcaRoll {
    <#
      Roll one app to an image, wait, health-check, and ROLL BACK on failure.

      -HealthCheck is a scriptblock returning $true/$false. It is deliberately injected rather than
      hard-coded: the caller owns what "healthy" means, and an offline test can drive this whole
      function with no Azure at all.

      🔒 THE ROLLBACK TARGET IS CAPTURED BEFORE ANYTHING CHANGES. Reading it afterwards means
      reading the state the failed roll just created.
    #>
    param(
        [Parameter(Mandatory)][string]$SubscriptionId,
        [Parameter(Mandatory)][string]$ResourceGroup,
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$Image,
        [string]$ContainerName,
        [scriptblock]$HealthCheck,
        [int]$TimeoutSeconds = 600,
        # PIM 100.114: the app's size, carried by the roll's OWN write (Set-PimAcaAppImage -Resize) and read back after it.
        # Without -Resize, and on the rollback, the template goes back with the resources it was read with -- unchanged.
        [scriptblock]$Resize,
        # CR7 (PIM 100.168): other named containers rolled in the SAME write (Set-PimAcaAppImage -SidecarImages), and put
        # back with the Manager on a rollback. Only containers the app carries count. Empty = exactly today's roll.
        [hashtable]$SidecarImages
    )
    $result = @{ app = $Name; from = ''; to = $Image; rolled = $false; healthy = $null
                 rolledBack = $false; state = ''; reason = ''
                 resized = $false; sizeFrom = ''; size = ''; sizeConfirmed = $null; sizeDetail = ''; sidecars = @{}; sidecarsFrom = @{} }

    $app = Get-PimAcaApp -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $Name
    if (-not $app) { $result.reason = "container app '$Name' not found"; return $result }
    $result.from = Get-PimAcaAppImage -App $app -ContainerName $ContainerName
    $scMove = @{}; $scFrom = @{}
    if ($SidecarImages -and $SidecarImages.Count) {
        foreach ($scName in @($SidecarImages.Keys)) {
            $want = "$($SidecarImages[$scName])".Trim()
            if (-not $want) { continue }
            $sc = @(@($app.properties.template.containers) | Where-Object { $_ -and "$($_.name)" -eq "$scName" }) | Select-Object -First 1
            if (-not $sc) { continue }
            if ("$($sc.image)" -ne $want) { $scMove["$scName"] = $want; $scFrom["$scName"] = "$($sc.image)" }
        }
    }
    $result.sidecars = $scMove; $result.sidecarsFrom = $scFrom

    if ("$($result.from)" -eq "$Image" -and -not $scMove.Count) {
        $result.reason = 'already on this image -- nothing to roll'
        $result.healthy = $true
        return $result
    }

    $rollResizeOut = @{}
    $setArgs = @{ SubscriptionId = $SubscriptionId; ResourceGroup = $ResourceGroup; Name = $Name; Image = $Image; ContainerName = $ContainerName; Resize = $Resize; ResizeOut = $rollResizeOut }
    if ($scMove.Count) { $setArgs['SidecarImages'] = $scMove }
    [void](Set-PimAcaAppImage @setArgs)
    $rollResize = $null; if ($rollResizeOut.ContainsKey('applied')) { $rollResize = $rollResizeOut['applied'] }
    $result.state = Wait-PimAcaProvisioned -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $Name -TimeoutSeconds $TimeoutSeconds
    if ($result.state -notmatch '(?i)^Succeeded$') {
        $result.reason = "provisioning ended '$($result.state)'"
    } else {
        $result.rolled = $true
    }
    if ($rollResize) {
        # The size went out in the SAME write as the image: read it back from the app, never assume it.
        $result.resized = $true; $result.sizeFrom = "$($rollResize.from)"; $result.sizeDetail = "$($rollResize.detail)"
        $result.size = ('{0} CPU / {1}' -f $rollResize.cpu.ToString('0.0#', [Globalization.CultureInfo]::InvariantCulture), $rollResize.memory)
        try {
            $back = Get-PimAcaApp -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $Name
            $bcs = @($back.properties.template.containers)
            $bt = if ("$ContainerName".Trim()) { @($bcs | Where-Object { "$($_.name)" -eq "$ContainerName".Trim() }) | Select-Object -First 1 } elseif ($bcs.Count -eq 1) { $bcs[0] } else { $null }
            $bCpu = 0.0; $bMem = 0.0; $wMem = 0.0
            $okC = ($bt -and $bt.resources -and [double]::TryParse("$($bt.resources.cpu)", [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$bCpu))
            $okM = ($bt -and $bt.resources -and [double]::TryParse(("$($bt.resources.memory)" -replace '(?i)\s*gi$', ''), [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$bMem))
            [void][double]::TryParse(("$($rollResize.memory)" -replace '(?i)\s*gi$', ''), [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$wMem)
            $result.sizeConfirmed = [bool]($okC -and $okM -and $bCpu -eq [double]$rollResize.cpu -and $bMem -eq $wMem)
        } catch { $result.sizeConfirmed = $false }
    }

    if ($result.rolled -and $HealthCheck) {
        try { $result.healthy = [bool](& $HealthCheck) }
        catch { $result.healthy = $false; $result.reason = "health check threw: $($_.Exception.Message)" }
    } elseif ($result.rolled) {
        # No health check supplied is NOT health. Say so rather than imply a pass.
        $result.healthy = $null
        $result.reason = 'rolled, but NO health check was supplied -- this update is unverified'
    }

    if ($result.rolled -and $result.healthy -eq $false -and "$($result.from)".Trim()) {
        $backArgs = @{ SubscriptionId = $SubscriptionId; ResourceGroup = $ResourceGroup; Name = $Name; Image = $result.from; ContainerName = $ContainerName }
        if ($scFrom.Count) { $backArgs['SidecarImages'] = $scFrom }
        [void](Set-PimAcaAppImage @backArgs)
        $back = Wait-PimAcaProvisioned -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $Name -TimeoutSeconds $TimeoutSeconds
        $result.rolledBack = ($back -match '(?i)^Succeeded$')
        if (-not $result.rolledBack) {
            $result.reason += " AND THE ROLLBACK FAILED ('$back') -- this environment is on $Image unverified."
        }
    }
    $result
}

function Set-PimAcaJobImage {
    <#
      The same swap for a Container Apps JOB (the tick, the downlink, and the updater itself).
      🪤 A job that stamps its OWN image takes effect on its NEXT execution -- the run in progress
      keeps the image it started with and finishes normally. That is safe, and it is why the
      updater must roll itself LAST: everything else is already on the new build by then.
    #>
    param(
        [Parameter(Mandatory)][string]$SubscriptionId,
        [Parameter(Mandatory)][string]$ResourceGroup,
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$Image,
        [string]$ContainerName
    )
    $path = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/jobs/$Name"
    $job = Invoke-PimArm -Method GET -Path $path -ApiVersion $script:PimAcaApi
    if (-not $job) { throw "Set-PimAcaJobImage: job '$Name' not found in $ResourceGroup." }
    $containers = @($job.properties.template.containers)
    if (-not $containers.Count) { throw "Set-PimAcaJobImage: '$Name' declares no containers." }
    $target = if ("$ContainerName".Trim()) {
                  @($containers | Where-Object { "$($_.name)" -eq "$ContainerName".Trim() }) | Select-Object -First 1
              } elseif ($containers.Count -eq 1) { $containers[0] } else { $null }
    if (-not $target) { throw "Set-PimAcaJobImage: pass -ContainerName; '$Name' has $($containers.Count) containers." }
    $target.image = $Image
    Invoke-PimArm -Method PATCH -Path $path -Body @{ properties = @{ template = $job.properties.template } } -ApiVersion $script:PimAcaApi
}

function Stop-PimAcaJobOtherVersionExecutions {
    <#
      PIM 100.166 (b) / framework 12.24 (SI's rule, 2026-10-15: "the updater cancels a run that started on another version").
      With a 7-day run limit an execution that started on the OLD image could keep running old code for days after the roll.
      Run by the updater right after it rolled the job: every execution still Running / Processing whose containers do NOT run
      -KeepImage is stopped (ARM POST <job>/executions/<name>/stop). The scheduler then closes its 'running' records as
      interrupted by the update (its version differs) -- not a failure, the job runs again on its next turn, on the new code.
      Kept: an execution on -KeepImage, and one whose image cannot be read (never stop what cannot be judged). Never throws.
      -Arm: param($Method, $Path) -> GET returns the list's items (all pages), POST the answer; a test seam.
      Returns @{ ok; stopped[]; kept[]; failed[]; detail }.
      -ImageOnly (IMAGE-30MIN-1 point 3 / IMAGE-ONLY-NO-STOP-1, 3.1.91): an image-only update (same code, new base image) NEVER
      stops a running execution -- it finishes on its old image and the next run starts on the new one. No ARM call at all.
    #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$Name,
          [Parameter(Mandatory)][string]$KeepImage, [scriptblock]$Arm, [switch]$ImageOnly)
    if ($ImageOnly) {
        return [pscustomobject]@{ ok = $true; stopped = @(); kept = @(); failed = @(); detail = "image-only update: a running run of $Name is never stopped -- it finishes on its old image, the next run starts on the new one" }
    }
    if (-not $Arm) { $Arm = { param($m, $p) if ($m -eq 'GET') { @(Invoke-PimArm -Method GET -Path $p -ApiVersion $script:PimAcaApi -All) } else { Invoke-PimArm -Method $m -Path $p -ApiVersion $script:PimAcaApi -Body @{} } } }
    $jobId = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/jobs/$Name"
    $stopped = New-Object System.Collections.Generic.List[string]; $kept = New-Object System.Collections.Generic.List[string]; $failed = New-Object System.Collections.Generic.List[string]
    $list = @()
    try { $list = @(& $Arm 'GET' "$jobId/executions?api-version=$($script:PimAcaApi)") }
    catch { return [pscustomobject]@{ ok = $false; stopped = @(); kept = @(); failed = @(); detail = "the runs of $Name could not be listed ($((("$($_.Exception.Message)") -split "`n")[0])) -- an old-version run, if any, finishes by itself" } }
    $items = @(foreach ($x in $list) { if ($x -and $x.PSObject.Properties['value']) { @($x.value) } elseif ($x) { $x } })
    foreach ($e in $items) {
        $st = "$($e.properties.status)".Trim()
        if ($st -notmatch '^(?i)(Running|Processing)$') { continue }
        $en = "$($e.name)".Trim(); if (-not $en) { continue }
        $imgs = @(@($e.properties.template.containers) | ForEach-Object { "$($_.image)".Trim() } | Where-Object { $_ })
        if (-not $imgs.Count -or ($imgs -contains "$KeepImage".Trim())) { $kept.Add($en); continue }
        try { [void](& $Arm 'POST' "$jobId/executions/$en/stop?api-version=$($script:PimAcaApi)"); $stopped.Add("$en ($($imgs -join ', '))") }
        catch { $failed.Add("$en ($((("$($_.Exception.Message)") -split "`n")[0]))") }
    }
    $detail = if ($stopped.Count -or $failed.Count) {
        ('runs of {0} on another version: {1} stopped{2}{3}' -f $Name, $stopped.Count, $(if ($stopped.Count) { " ($($stopped -join '; '))" } else { '' }), $(if ($failed.Count) { "; NOT stopped: $($failed -join '; ')" } else { '' }))
    } else { "no run of $Name on another version" }
    return [pscustomobject]@{ ok = (-not $failed.Count); stopped = @($stopped.ToArray()); kept = @($kept.ToArray()); failed = @($failed.ToArray()); detail = $detail }
}

function Get-PimUpdaterFollowUpDecision {
    <#
      §71.44 (operator, 2026-09-18) -- PURE. Should the updater start ONE more run of itself?

      🔴 WHY. An update run is executed by the updater image that was installed BEFORE it, so anything a
      release changes in the updater takes effect one run LATE. Measured 2026-09-18: the 2.4.367 updater
      rolled internal and both test tenants to 2.4.369, but the step that records the ring (§71.43) only exists
      in 2.4.369 -- so all three Managers showed "update ring: not recorded" until the next 03:00. A
      follow-up run on the NEW image closes that gap for this and every future updater change: it finds
      the same version already running (a no-op roll) and does the new work -- recording, reporting.

      Starts ONLY when this run moved the job onto a DIFFERENT image (stamped, and before != after).
      The follow-up runs that new image, finds its own image already equal to the target, and so can
      never start another: no loop by construction, not by a counter.
      Returns @{ start = [bool]; reason = [string] }.
    #>
    param(
        [AllowEmptyString()][AllowNull()][string]$SelfImageBefore,
        [AllowEmptyString()][AllowNull()][string]$TargetImage,
        [bool]$Stamped,
        # PIM_UPDATE_NO_FOLLOWUP=1 -- an explicit off switch for an operator who needs it.
        [AllowEmptyString()][AllowNull()][string]$Disable
    )
    if ("$Disable".Trim() -eq '1') { return @{ start = $false; reason = 'disabled (PIM_UPDATE_NO_FOLLOWUP=1)' } }
    if (-not $Stamped) { return @{ start = $false; reason = 'this job did not move to a new image this run' } }
    $b = "$SelfImageBefore".Trim(); $a = "$TargetImage".Trim()
    if (-not $a) { return @{ start = $false; reason = 'no target image known' } }
    if (-not $b) { return @{ start = $false; reason = 'the image this run started from is unknown -- not guessing' } }
    if ($b -ieq $a) { return @{ start = $false; reason = 'already on the target image (this IS the follow-up, or nothing changed)' } }
    return @{ start = $true; reason = "the updater moved $b -> $a; one follow-up run lets the NEW updater do its own work now, not at the next schedule" }
}

function Start-PimAcaJobExecution {
    <#
      §71.44 -- start ONE execution of a Container Apps job (ARM POST .../jobs/<name>/start).
      🪤 It runs right after this same job PATCHED its own image, so the job is often still provisioning
      and ARM answers 409 -- a wait, not a failure (the B8 lesson). Bounded backoff on 409 only.
      NEVER throws: returns @{ ok; execution; reason }. A follow-up that could not start costs one
      night's delay, and must never turn a successful update red.
      -Invoke / -Sleep are test seams (default: Invoke-PimArm / Start-Sleep).
    #>
    param(
        [Parameter(Mandatory)][string]$SubscriptionId,
        [Parameter(Mandatory)][string]$ResourceGroup,
        [Parameter(Mandatory)][string]$Name,
        [int[]]$Waits = @(0, 10, 20, 40, 60),
        [scriptblock]$Invoke,
        [scriptblock]$Sleep
    )
    $path = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/jobs/$Name/start"
    if (-not $Invoke) { $Invoke = { param($p) Invoke-PimArm -Method POST -Path $p -ApiVersion $script:PimAcaApi -Body @{} } }
    if (-not $Sleep)  { $Sleep  = { param($s) Start-Sleep -Seconds $s } }
    $lastErr = ''
    foreach ($w in $Waits) {
        if ($w) { & $Sleep $w }
        try {
            $r = & $Invoke $path
            $exec = if ($r -and $r.PSObject.Properties['name']) { "$($r.name)" } else { '' }
            return @{ ok = $true; execution = $exec; reason = 'started' }
        } catch {
            $lastErr = "$($_.Exception.Message)"
            if ($lastErr -notmatch '(?i)OperationInProgress|active provisioning operation|\b409\b') { break }
        }
    }
    return @{ ok = $false; execution = ''; reason = $lastErr }
}

function Test-PimArmBusyError {
    <#
      100.50 -- PURE. Is this ARM failure "another operation on the same Container Apps job/app is still running"?
      ARM answers HTTP 409 ContainerAppsJobOperationInProgress (apps: ...OperationInProgress / "active provisioning operation")
      to a write that arrives while the previous write's provisioning is still in flight. That is a WAIT, never a failure.
      🔒 A bare 409 is NOT enough: a 409 Conflict for any other reason is a real answer, and retrying it costs two minutes.
    #>
    param([AllowEmptyString()][AllowNull()][string]$Message)
    return ("$Message" -match '(?i)OperationInProgress|active provisioning operation')
}

function Test-PimArmNetworkError {
    <#
      2.4.649 -- PURE. Did the request never reach ARM (a socket error inside the job's container -- no HTTP status at all)?
      Live 2026-10-18 (internal, the follow-up updater run): "GET .../containerApps/ca-pim-rfa -> HTTP 0 : Cannot assign requested
      address" -- the app was already on the target and the run reported it "still on the previous build". The writes this is
      used for (an image PATCH) are idempotent, so the request is simply asked again. 🔒 Only HTTP 0 / a socket-level message:
      an ARM answer (4xx / 5xx with a status) is never treated as one.
    #>
    param([AllowEmptyString()][AllowNull()][string]$Message)
    $m = "$Message"
    if ($m -match '(?i)-> HTTP [1-9]\d\d\b') { return $false }
    return ($m -match '(?i)-> HTTP 0\b|Cannot assign requested address|No such host is known|connection (was )?(reset|refused|forcibly closed)|An error occurred while sending the request|The SSL connection could not be established|Name or service not known|timed out')
}

function Invoke-PimArmBusyRetry {
    <#
      100.50 -- run ONE ARM write on a Container Apps job/app and wait out "an operation is in progress" (Test-PimArmBusyError),
      bounded: -Waits seconds between attempts (default 6 x 20 s), the service's Retry-After when it sent one (at most 120 s).
      Any other failure is rethrown AT ONCE; the last busy failure is rethrown after the last wait (its message still says
      OperationInProgress, so the caller can word it as "busy" -- never as a broken update).
      MEASURED 2026-10-10 (live, every updater run on a production tenant and two MSP test environments):
        sizing: ca-pim-tick not sized: PATCH .../jobs/ca-pim-tick -> HTTP 409 : ContainerAppsJobOperationInProgress
        could not record the applied Invardia sequence ...: PATCH .../jobs/ca-pim-update -> HTTP 409 : ContainerAppsJob...
      Both writes came seconds after a write to the SAME job (the tick roll; the previous env-variable PATCH).
      -Write is the write (a scriptblock; invoked in the caller's scope chain -- dynamic scope, so it sees the caller's
      variables). -Sleep is a test seam. Locals carry a __pimBr prefix so they can never shadow a variable -Write uses.
    #>
    # -NetworkWaits (2.4.649, opt-in, ONLY for an idempotent write such as an image PATCH): a request that never reached ARM
    # (Test-PimArmNetworkError) is asked again after each wait; without it such a failure is rethrown at once, as before.
    param([Parameter(Mandatory)][scriptblock]$Write, [int[]]$Waits = @(20, 20, 20, 20, 20, 20), [scriptblock]$Sleep, [int[]]$NetworkWaits = @())
    if (-not $Sleep) { $Sleep = { param($s) Start-Sleep -Seconds $s } }
    $__pimBrTry = 0; $__pimBrNet = 0
    while ($true) {
        $__pimBrT0 = [datetime]::UtcNow
        try {
            $__pimBrRes = & $Write
            return $__pimBrRes
        } catch {
            if ($__pimBrNet -lt @($NetworkWaits).Count -and (Test-PimArmNetworkError -Message "$($_.Exception.Message)")) {
                $__pimBrNw = [int]@($NetworkWaits)[$__pimBrNet]; $__pimBrNet++
                if ($__pimBrNw -gt 0) { & $Sleep $__pimBrNw }
                continue
            }
            if (-not (Test-PimArmBusyError -Message "$($_.Exception.Message)") -or $__pimBrTry -ge @($Waits).Count) { throw }
            $__pimBrWait = [int]@($Waits)[$__pimBrTry]; $__pimBrTry++
            $__pimBrLast = $global:PimLastRestError
            if ($__pimBrLast -and $__pimBrLast.PSObject.Properties['retryAfter'] -and [int]$__pimBrLast.retryAfter -gt 0 -and
                $__pimBrLast.PSObject.Properties['atUtc'] -and [datetime]$__pimBrLast.atUtc -ge $__pimBrT0) {
                $__pimBrWait = [Math]::Min(120, [int]$__pimBrLast.retryAfter)
            }
            if ($__pimBrWait -gt 0) { & $Sleep $__pimBrWait }
        }
    }
}

function Set-PimAcaJobEnvValues {
    <#
      100.50 -- set SEVERAL environment variables on a Container Apps Job in ONE read-modify-write PATCH, wait out a busy job
      (Invoke-PimArmBusyRetry), then READ EVERY ONE BACK. Same rules as Set-PimAcaJobEnvValue (never a fragment PATCH, never
      echo a value), one PATCH instead of one per variable.
      🔴 WHY ONE PATCH: the updater recorded its applied Invardia sequence as THREE back-to-back Set-PimAcaJobEnvValue calls
      (right after a fourth, PIM_UPDATE_LAST_GOOD). Every PATCH starts a provisioning operation on the job, so the next one,
      a second later, was refused "HTTP 409 ContainerAppsJobOperationInProgress" -- on every ring-1 run (2026-10-10). The
      watermark that stops a replay was therefore never (fully) written. One PATCH = nothing for it to collide with.
      -Values: an ordered dictionary name -> value. -Waits / -Sleep: passed to Invoke-PimArmBusyRetry.
      Returns @{ written = names[] }. Throws on a refused write or a read-back mismatch.
    #>
    param(
        [Parameter(Mandatory)][string]$SubscriptionId,
        [Parameter(Mandatory)][string]$ResourceGroup,
        [Parameter(Mandatory)][string]$JobName,
        [Parameter(Mandatory)][System.Collections.IDictionary]$Values,
        [string]$ContainerName,
        [int[]]$Waits = @(20, 20, 20, 20, 20, 20),
        [scriptblock]$Sleep
    )
    $path = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/jobs/$JobName"
    $pick = {
        param($jobObj)
        $cs = @($jobObj.properties.template.containers)
        if ("$ContainerName".Trim()) { return (@($cs | Where-Object { "$($_.name)" -eq "$ContainerName".Trim() }) | Select-Object -First 1) }
        if ($cs.Count -eq 1) { return $cs[0] }
        return $null
    }
    if (-not $Values.Count) { return [pscustomobject]@{ written = @() } }
    # The GET is inside the retried write: a read taken BEFORE a wait would PATCH back a template that is stale by then.
    $writeAll = {
        $job = Invoke-PimArm -Method GET -Path $path -ApiVersion $script:PimAcaApi
        if (-not $job) { throw "Set-PimAcaJobEnvValues: job '$JobName' not found in $ResourceGroup." }
        $target = & $pick $job
        if (-not $target) { throw "Set-PimAcaJobEnvValues: pass -ContainerName; '$JobName' has $(@($job.properties.template.containers).Count) containers." }
        $envList = New-Object System.Collections.Generic.List[object]
        foreach ($v in @($target.env)) { if ($v -and -not $Values.Contains("$($v.name)")) { $envList.Add($v) | Out-Null } }
        foreach ($k in @($Values.Keys)) { $envList.Add([pscustomobject]@{ name = "$k"; value = "$($Values[$k])" }) | Out-Null }
        $target | Add-Member -NotePropertyName 'env' -NotePropertyValue @($envList.ToArray()) -Force
        Invoke-PimArm -Method PATCH -Path $path -Body @{ properties = @{ template = $job.properties.template } } -ApiVersion $script:PimAcaApi
    }
    [void](Invoke-PimArmBusyRetry -Write $writeAll -Waits $Waits -Sleep $Sleep)
    $back = Invoke-PimArm -Method GET -Path $path -ApiVersion $script:PimAcaApi
    $bt = & $pick $back
    foreach ($k in @($Values.Keys)) {
        $stored = $null
        foreach ($v in @($bt.env)) { if ($v -and "$($v.name)" -eq "$k") { $stored = "$($v.value)"; break } }
        if ($null -eq $stored) { throw "Set-PimAcaJobEnvValues [$JobName]: wrote $k but it is ABSENT on read-back." }
        if ($stored -cne "$($Values[$k])") { throw "Set-PimAcaJobEnvValues [$JobName]: wrote $k but read back a DIFFERENT value (wrote $("$($Values[$k])".Length) chars, read back $($stored.Length))." }
    }
    return [pscustomobject]@{ written = @(@($Values.Keys) | ForEach-Object { "$_" }) }
}

function Get-PimAcaImageRepo {
    <#
      The REPOSITORY half of a container image reference, with the tag or digest removed.

        acr.azurecr.io/pim-manager:2.4.304        -> acr.azurecr.io/pim-manager
        acr.azurecr.io/pim-manager@sha256:abc...  -> acr.azurecr.io/pim-manager
        acr.azurecr.io/pim-manager                -> acr.azurecr.io/pim-manager

      Pure, so the comparison that decides WHICH jobs an unattended updater is allowed to touch is
      provable offline. 🪤 The colon test must be anchored past the last '/': a registry may carry a
      PORT (`registry:5000/pim-manager`), and splitting on the first colon would turn that into the
      repository "registry", matching everything and nothing.
    #>
    param([string]$Image)
    $s = "$Image".Trim()
    if (-not $s) { return '' }
    $at = $s.IndexOf('@')
    if ($at -ge 0) { return $s.Substring(0, $at) }
    $slash = $s.LastIndexOf('/')
    $colon = $s.LastIndexOf(':')
    if ($colon -gt $slash) { return $s.Substring(0, $colon) }
    $s
}

function Get-PimAcaJobRollPlan {
    <#
      §53.5 -- WHICH jobs in this environment the nightly updater should roll.

      The updater used to roll a hardcoded three: the Manager, the tick job, and itself. Every other
      job in the resource group then drifted FOREVER. Measured at a managed tenant, where a green update
      execution left `ca-pim-downlink-s6` on a digest carrying NO TAG AT ALL -- a dangling manifest
      from a build whose tag had since moved, i.e. the job was running code nobody could name. MSP
      topologies are exactly where the extra jobs live, so "the three we thought of" was never the
      right set.

      🔒 THE RULE IS "SAME REPOSITORY", NOT "EVERY JOB". An unattended process with Contributor on a
      resource group must not retag a job it knows nothing about -- a customer's own job in the same
      group is not ours to move, and pointing it at the Manager image would break it outright.
      Matching on the repository the target image comes from is the narrowest test that still covers
      every job the solution deploys, present and future.

      🪤 A MULTI-CONTAINER job is SKIPPED, not guessed at. Which container carries the solution's
      image is exactly the ambiguity that made `Set-PimAcaAppImage` refuse a bare [0].

      Returns { repo; roll[]; skip[] } -- pure; no ARM, no side effects.
    #>
    param(
        [object[]]$Jobs,
        [Parameter(Mandatory)][string]$TargetImage,
        [string[]]$Exclude = @()
    )
    $repo = Get-PimAcaImageRepo -Image $TargetImage
    $ex   = @(@($Exclude) | ForEach-Object { "$_".Trim() } | Where-Object { $_ })
    $roll = @(); $skip = @()
    foreach ($j in @($Jobs)) {
        $name = "$($j.name)".Trim()
        if (-not $name) { continue }
        if ($ex -contains $name) {
            $skip += [pscustomobject]@{ name = $name; reason = 'rolled separately' }
            continue
        }
        $cs = @($j.properties.template.containers)
        if ($cs.Count -ne 1) {
            $skip += [pscustomobject]@{ name = $name; reason = "has $($cs.Count) containers -- roll it explicitly" }
            continue
        }
        $cur = Get-PimAcaImageRepo -Image "$($cs[0].image)"
        if (-not $cur) {
            $skip += [pscustomobject]@{ name = $name; reason = 'declares no image' }
            continue
        }
        if ($cur -ine $repo) {
            $skip += [pscustomobject]@{ name = $name; reason = "runs '$cur', not '$repo'" }
            continue
        }
        $roll += [pscustomobject]@{ name = $name; from = "$($cs[0].image)"; state = "$($j.properties.provisioningState)" }
    }
    [pscustomobject]@{ repo = $repo; roll = @($roll); skip = @($skip) }
}

function Test-PimAcaRollNoop {
    <#
      PURE. Is a roll-plan entry ALREADY on the target image (same string, case-insensitive)? Then the updater counts it and
      does not PATCH it. Live 2026-10-24 03:00 (two customer environments, ticket SUP-2026-00307): the nightly run
      re-PATCHed ca-pim-downlink-s6, which the 23:47 roll had already moved to 2.4.672, and ARM answered "HTTP 400
      InvalidRequestContent -- Could not find member 'error' on object of type 'ResourceDefinition'"; the healthy install
      was reported pim-upd-0101 "still on the previous build". The Manager already skips this case ("already on this
      image -- nothing to roll"); the discovered jobs and apps now do the same. A digest target never matches a tag: rolled.
    #>
    # -State (re-review 2026-12-15): on the target image but its last provisioning FAILED = written again (else nothing ever repairs
    # it and every run reports it as not verified). '' = not known: as before.
    param([AllowEmptyString()][string]$From, [AllowEmptyString()][string]$TargetImage, [AllowEmptyString()][string]$State = '')
    if ("$State".Trim() -match '(?i)^(Failed|Canceled)$') { return $false }
    $f = "$From".Trim(); $t = "$TargetImage".Trim()
    return ([bool]($f -and $t -and $f -ieq $t))
}

function Get-PimAcaNotVerified {
    <#
      DEPLOY-3 v2 (3.1.93 review A1): the updater moves ITSELF only after every other component was rolled AND VERIFIED HEALTHY.
      A roll that ARM accepted proves nothing yet (Set-PimAcaAppImage / Set-PimAcaJobImage do not wait). This reads every named
      component back until it is proven or -TimeoutSeconds is over:
        job   its template names -TargetImage and its provisioning ended 'Succeeded' (a job that is gone = nothing to prove)
        app   provisioning 'Succeeded', its template names the image AND the active (latest READY) revision runs that image and
              is not Failed / Degraded / Unhealthy (the Manager's own health rule; a scale-to-zero app is healthy)
      -> @( { name; why } ), one per component that is NOT proven; empty = all verified. Never throws: a read that fails is
      asked again, and at the end it is 'could not be read' -- never taken as healthy. Reads only.
    #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$TargetImage,
          [string[]]$Jobs = @(), [string[]]$Apps = @(), [int]$TimeoutSeconds = 300, [int]$PollSeconds = 10, [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s })
    $open = New-Object System.Collections.Generic.List[object]
    foreach ($n in @($Jobs | Where-Object { "$_".Trim() } | Select-Object -Unique)) { $open.Add([pscustomobject]@{ kind = 'job'; name = "$n"; why = 'not read' }) }
    foreach ($n in @($Apps | Where-Object { "$_".Trim() } | Select-Object -Unique)) { $open.Add([pscustomobject]@{ kind = 'app'; name = "$n"; why = 'not read' }) }
    $waited = 0
    while ($open.Count) {
        foreach ($c in @($open.ToArray())) {
            $why = ''; $final = $false
            try {
                $type = if ($c.kind -eq 'job') { 'jobs' } else { 'containerApps' }
                $o = Invoke-PimArm -Method GET -ApiVersion $script:PimAcaApi -Path "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/$type/$($c.name)"
                $img = "$(@($o.properties.template.containers)[0].image)"; $st = "$($o.properties.provisioningState)"
                if ($img -ine $TargetImage) { $why = "names '$img'" }
                elseif ($st -match '(?i)^(Failed|Canceled)$') { $why = "its provisioning ended '$st'"; $final = $true }
                elseif ($st -and $st -notmatch '(?i)^Succeeded$') { $why = "its provisioning is still '$st'" }
                elseif ($c.kind -eq 'app') {
                    $rev = Get-PimAcaActiveRevision -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $c.name
                    $rImg = if ($rev) { "$(@($rev.properties.template.containers)[0].image)" } else { '' }
                    if (-not $rev) { $why = 'has no active revision' }
                    elseif ($rImg -ine $TargetImage) { $why = "the new revision is not ready: '$($rev.name)' still serves '$rImg'" }
                    elseif ("$($rev.properties.runningState)" -match '(?i)^(Failed|Degraded)$' -or "$($rev.properties.healthState)" -match '(?i)^Unhealthy$') { $why = "revision '$($rev.name)' is $($rev.properties.runningState) / $($rev.properties.healthState)" }
                    elseif ("$($rev.properties.runningState)" -match '(?i)^Activat') { $why = "revision '$($rev.name)' is still starting ($($rev.properties.runningState))" }
                }
            } catch {
                $m = (("$($_.Exception.Message)") -split "`n")[0]
                if ($c.kind -eq 'job' -and $m -match '(?i)HTTP 404|ContainerAppsJobNotFound') { $why = '' } else { $why = "could not be read ($m)" }
            }
            $c.why = $why
            if (-not $why) { [void]$open.Remove($c) } elseif ($final) { $c | Add-Member -NotePropertyName 'final' -NotePropertyValue $true -Force }
        }
        if (-not @($open | Where-Object { -not $_.PSObject.Properties['final'] }).Count -or $waited -ge $TimeoutSeconds) { break }
        & $Sleep $PollSeconds; $waited += [Math]::Max(1, $PollSeconds)
    }
    return @($open | ForEach-Object { [pscustomobject]@{ name = $_.name; why = $_.why } })
}

function Get-PimAcaJobs {
    <#
      Every Container Apps Job in a resource group. 🪤 LIST, not a per-name GET: the updater does not
      know what else was deployed alongside it, which is the entire point of §53.5.
    #>
    param(
        [Parameter(Mandatory)][string]$SubscriptionId,
        [Parameter(Mandatory)][string]$ResourceGroup
    )
    $path = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/jobs"
    @(Invoke-PimArm -Method GET -Path $path -ApiVersion $script:PimAcaApi -All)
}

function Get-PimAcaApps {
    <#
      Every Container App in a resource group (LIST). 2026-10-02: the access request broker (ca-pim-rfa) is an APP running
      the same image as the Manager, and the updater only knew the Manager by name -- measured on internal, the broker
      stayed on 2.4.478 while ring 1 moved to 2.4.481. The apps go through the same "same repository" plan as the jobs.
    #>
    param(
        [Parameter(Mandatory)][string]$SubscriptionId,
        [Parameter(Mandatory)][string]$ResourceGroup
    )
    $path = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/containerApps"
    @(Invoke-PimArm -Method GET -Path $path -ApiVersion $script:PimAcaApi -All)
}

function Set-PimAcaJobEnvValue {
    <#
      Add or update ONE environment variable on a Container Apps Job, leaving the rest alone.

      🔴 READ-MODIFY-WRITE, NEVER A FRAGMENT PATCH. A PATCH carrying only the one variable replaces
      the whole container array and takes every other variable with it -- which on the update job
      would delete PIM_SubscriptionId / PIM_ResourceGroup / PIM_ManagerApp and leave a job that
      starts, reads nothing, and exits 2 every night. Same lesson as Set-PimAcaAppImage, and the
      same reason `az containerapp job update` gets --set-env-vars rather than --replace-env-vars.

      Used by §55 to record the version this environment last BUILT, so tomorrow night is a roll
      and not another build.
    #>
    param(
        [Parameter(Mandatory)][string]$SubscriptionId,
        [Parameter(Mandatory)][string]$ResourceGroup,
        [Parameter(Mandatory)][string]$JobName,
        [Parameter(Mandatory)][string]$VariableName,
        [Parameter(Mandatory)][AllowEmptyString()][string]$Value,
        [string]$ContainerName
    )
    $path = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/jobs/$JobName"
    $job = Invoke-PimArm -Method GET -Path $path -ApiVersion $script:PimAcaApi
    if (-not $job) { throw "Set-PimAcaJobEnvValue: job '$JobName' not found in $ResourceGroup." }
    $containers = @($job.properties.template.containers)
    if (-not $containers.Count) { throw "Set-PimAcaJobEnvValue: '$JobName' declares no containers." }
    $target = if ("$ContainerName".Trim()) {
                  @($containers | Where-Object { "$($_.name)" -eq "$ContainerName".Trim() }) | Select-Object -First 1
              } elseif ($containers.Count -eq 1) { $containers[0] } else { $null }
    if (-not $target) { throw "Set-PimAcaJobEnvValue: pass -ContainerName; '$JobName' has $($containers.Count) containers." }

    $envList = New-Object System.Collections.Generic.List[object]
    $found = $false
    foreach ($v in @($target.env)) {
        if (-not $v) { continue }
        if ("$($v.name)" -eq $VariableName) {
            $envList.Add([pscustomobject]@{ name = $VariableName; value = $Value }) | Out-Null
            $found = $true
        } else { $envList.Add($v) | Out-Null }
    }
    if (-not $found) { $envList.Add([pscustomobject]@{ name = $VariableName; value = $Value }) | Out-Null }
    $target | Add-Member -NotePropertyName 'env' -NotePropertyValue @($envList.ToArray()) -Force

    $res = Invoke-PimArm -Method PATCH -Path $path -Body @{ properties = @{ template = $job.properties.template } } -ApiVersion $script:PimAcaApi

    # 🔴 B9 (2026-09-10) -- AN ENV VAR THAT LOOKS SET AND IS NOT IS INVISIBLE UNTIL 03:00.
    # A customer environment's PIM_UPDATE_SOURCE_URL had been TRUNCATED AT THE FIRST '&' -- stored as 88 chars
    # whose only query parameter was 'spr', with NO sig=. Every fetch went out ANONYMOUS, storage
    # answered 409 "Public access is not permitted", and the updater correctly refused to roll. The
    # environment sat a release behind and the stored value looked perfectly plausible.
    # 🪤 The cause was `az ... --set-env-vars`: az is az.cmd, cmd.exe treats '&' as a command
    # separator, and the value is cut WITHOUT ERROR. Third member of a family this repo has already
    # recorded twice (§46.1 the cost --query, §53.4c the az rest body). It fails OPEN every time.
    # 🔑 This path is ARM REST and never goes near cmd.exe, so it cannot truncate -- but "cannot"
    # was also true of the other two until it was not. A write that is not verified is a hope, so
    # READ IT BACK and compare. One GET, on a path that runs nightly at most.
    try {
        $back = Invoke-PimArm -Method GET -Path $path -ApiVersion $script:PimAcaApi
        $bc = @($back.properties.template.containers)
        $bt = if ("$ContainerName".Trim()) {
                  @($bc | Where-Object { "$($_.name)" -eq "$ContainerName".Trim() }) | Select-Object -First 1
              } elseif ($bc.Count -eq 1) { $bc[0] } else { $null }
        $stored = $null
        foreach ($v in @($bt.env)) { if ($v -and "$($v.name)" -eq $VariableName) { $stored = "$($v.value)"; break } }
        if ($null -eq $stored) { throw "wrote $VariableName but it is ABSENT on read-back." }
        if ($stored -ne $Value) {
            # 🔒 Never echo the value -- these carry SAS signatures. Lengths localise a truncation
            # precisely enough, and a truncation is exactly what this exists to catch.
            throw ("wrote $VariableName but the store returned a DIFFERENT value (wrote " +
                   "$($Value.Length) chars, read back $($stored.Length)). A value cut at the first " +
                   '& is the known shape -- never write one through az/cmd.exe.')
        }
    } catch { throw "Set-PimAcaJobEnvValue [$JobName]: $($_.Exception.Message)" }
    return $res
}

function Set-PimAcaAppEnvValue {
    <#
      Add or update ONE environment variable on a Container APP's container, leaving the rest alone, and READ IT BACK.
      The app counterpart of Set-PimAcaJobEnvValue -- same rule, same reason: a fragment PATCH replaces the container
      array and takes every other variable with it, so the app is GET, the one variable set inside what came back,
      and the whole template written again. The write creates a new revision (that is how Container Apps applies
      an env change). REQ-F: tools/setup/Set-PimEmergencyPassphrase.ps1 sets PIM_EmergencyVault on ca-pim-manager.
      Returns @{ changed; value } -- changed=$false when the variable already held the value (nothing written).
    #>
    param(
        [Parameter(Mandatory)][string]$SubscriptionId,
        [Parameter(Mandatory)][string]$ResourceGroup,
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$VariableName,
        [Parameter(Mandatory)][AllowEmptyString()][string]$Value,
        [string]$ContainerName
    )
    $path = Get-PimAcaAppId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $Name
    $pick = {
        param($appObj)
        $cs = @($appObj.properties.template.containers)
        if ("$ContainerName".Trim()) { return (@($cs | Where-Object { "$($_.name)" -eq "$ContainerName".Trim() }) | Select-Object -First 1) }
        if ($cs.Count -eq 1) { return $cs[0] }
        return $null
    }
    $app = Invoke-PimArm -Method GET -Path $path -ApiVersion $script:PimAcaApi
    if (-not $app) { throw "Set-PimAcaAppEnvValue: container app '$Name' not found in $ResourceGroup." }
    $target = & $pick $app
    if (-not $target) { throw "Set-PimAcaAppEnvValue: pass -ContainerName; '$Name' has $(@($app.properties.template.containers).Count) containers. Refusing to guess." }
    foreach ($v in @($target.env)) { if ($v -and "$($v.name)" -eq $VariableName -and "$($v.value)" -eq $Value -and -not "$($v.secretRef)".Trim()) { return [pscustomobject]@{ changed = $false; value = $Value } } }
    $envList = New-Object System.Collections.Generic.List[object]
    $found = $false
    foreach ($v in @($target.env)) {
        if (-not $v) { continue }
        if ("$($v.name)" -eq $VariableName) { $envList.Add([pscustomobject]@{ name = $VariableName; value = $Value }) | Out-Null; $found = $true }
        else { $envList.Add($v) | Out-Null }
    }
    if (-not $found) { $envList.Add([pscustomobject]@{ name = $VariableName; value = $Value }) | Out-Null }
    $target | Add-Member -NotePropertyName 'env' -NotePropertyValue @($envList.ToArray()) -Force
    [void](Invoke-PimArm -Method PATCH -Path $path -Body @{ properties = @{ template = $app.properties.template } } -ApiVersion $script:PimAcaApi)
    $back = Invoke-PimArm -Method GET -Path $path -ApiVersion $script:PimAcaApi
    $bt = & $pick $back
    $stored = $null
    foreach ($v in @($bt.env)) { if ($v -and "$($v.name)" -eq $VariableName) { $stored = "$($v.value)"; break } }
    if ($null -eq $stored) { throw "Set-PimAcaAppEnvValue [$Name]: wrote $VariableName but it is ABSENT on read-back." }
    if ($stored -ne $Value) { throw "Set-PimAcaAppEnvValue [$Name]: wrote $VariableName but read back a DIFFERENT value (wrote $($Value.Length) chars, read back $($stored.Length))." }
    return [pscustomobject]@{ changed = $true; value = $stored }
}
